#!/bin/sh
# Configure an installed x86_64 root and stage the EFI partition's files.
set -eu

[ "$#" -eq 5 ] || { echo "Usage: $0 ROOT EFI_TREE ROOT_PARTUUID KERNEL LIMINE" >&2; exit 2; }
root=$(CDPATH='' cd -- "$1" && pwd)
efi=$(CDPATH='' cd -- "$2" && pwd)
partuuid=$3
kernel=$4
limine=$5
[ "$root" != / ] && [ -f "$root/lib/apk/db/installed" ] && [ "$efi" != / ] || exit 1
[ "$(cat "$root/etc/apk/arch")" = x86_64 ] || exit 1
[ -z "$(ls -A -- "$efi")" ] || exit 1
if [ "${#partuuid}" -ne 36 ] ||
  ! printf '%s\n' "$partuuid" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'; then
  echo 'Invalid root PARTUUID.' >&2
  exit 1
fi
(
  cd -- "$kernel"
  [ "$(awk '{print $2}' SHA256SUMS)" = "$(printf '%s\n' bzImage kernel.release kernel.provenance)" ]
  sha256sum -c SHA256SUMS
)
version=$(cat "$kernel/kernel.release")
case "$version" in ''|*[!a-zA-Z0-9._+-]*) echo 'Invalid kernel release.' >&2; exit 1 ;; esac

files=$(dirname -- "$0")/../files
install -d -m 755 "$root/boot" "$root/var/lib/cloud"
printf 'PARTUUID=%s / ext4 defaults,noatime 1 1\n' "$partuuid" > "$root/etc/fstab"
# The kernel defaults to iocharset=utf8, which breaks VFAT case folding.
# Use the built-in Latin-1 case table and VFAT's separate UTF-8 conversion.
printf 'LABEL=EFI /boot vfat defaults,noatime,uid=0,gid=0,umask=077,iocharset=iso8859-1,utf8=1 0 0\n' >> "$root/etc/fstab"
# Fortis grows the directly mounted root by its sysfs device number.
cmdline="console=ttyS0,115200n8 console=tty0"
if [ "${USE_VM_INIT:-no}" = yes ]; then
  test -x "$root/usr/libexec/fortis/fortis-init"
  cmdline="init=/usr/libexec/fortis/fortis-init console=tty0 console=ttyS0,115200n8"
  if [ "${USE_VM_PROVISION:-no}" = no ]; then
    printf '\nCLOUD_USER=alpine\nSKIP_INIT_ACTIONS="expand_root enable_sshd"\n' >> "$root/etc/tiny-cloud.conf"
  fi
else
  printf '\nCLOUD_USER=alpine\nSKIP_INIT_ACTIONS=expand_root\n' >> "$root/etc/tiny-cloud.conf"
  install -m 644 "$files/vm-inittab" "$root/etc/inittab"
  while read -r level service; do
    target=/etc/init.d/$service
    [ -x "$root$target" ] || { echo "Missing OpenRC service: $target" >&2; exit 1; }
    install -d -m 755 "$root/etc/runlevels/$level"
    ln -s "$target" "$root/etc/runlevels/$level/$service"
  done < "$files/vm-runlevels"
fi

install -d -m 755 "$efi/EFI/BOOT" "$efi/limine"
install -m 644 "$limine/BOOTX64.EFI" "$efi/EFI/BOOT/BOOTX64.EFI"
install -m 644 "$limine/limine-bios.sys" "$efi/limine/limine-bios.sys"
install -m 644 "$kernel/bzImage" "$efi/vmlinuz-fortis"
cat > "$efi/limine/limine.conf" <<END
timeout: 0

/FortisNet Linux
    protocol: linux
    path: boot():/vmlinuz-fortis
    cmdline: root=PARTUUID=$partuuid rootfstype=ext4 rootwait psi=1 $cmdline
END
for key in source_sha256 config_sha256; do
  digest=$(sed -n "s/^$key=//p" "$kernel/kernel.provenance")
  [ "${#digest}" -eq 64 ] && printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$' || exit 1
  printf 'kernel_%s=%s\n' "$key" "$digest"
done >> "$root/etc/fortis-image"
printf 'kernel_version=%s\nkernel_root_partuuid=%s\n' "$version" "$partuuid" >> "$root/etc/fortis-image"
