#!/bin/sh
# Read an already assembled Node OS disk and verified kernel build outputs.
# Assemble a new disk with the new kernel, modules and initramfs. Leave the
# input disk and its Alpine fallback untouched. Run as root on Linux with
# the tools in Dockerfile.disk. Never execute a program from the guest.
set -eu

[ "$#" -eq 3 ] || { echo "Usage: $0 ORIGINAL.qcow2 KERNEL_DIRECTORY NEW.qcow2" >&2; exit 2; }
disk=$1
kernel=$2
output=$3
[ -f "$disk" ] && [ -d "$kernel" ] || exit 2
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "Disk already exists: $output" >&2
  exit 2
fi
(
  cd -- "$kernel"
  if [ "$(awk '{print $2}' SHA256SUMS)" != "$(printf '%s\n' bzImage modules.tar kernel.release kernel.provenance)" ]; then
    echo "Unexpected kernel checksum manifest" >&2
    exit 2
  fi
  sha256sum -c SHA256SUMS
)
version=$(cat "$kernel/kernel.release")
case "$version" in ''|*[!a-zA-Z0-9._+-]*) echo "Invalid kernel release" >&2; exit 2 ;; esac
tmp=$(mktemp -d)
stage=$(mktemp "$(dirname -- "$output")/.fortis-disk.XXXXXXXX")
mounted=no
cleanup() {
  if [ "$mounted" = yes ]; then umount "$tmp/guest" || return; fi
  rm -rf -- "$tmp"
  rm -f -- "$stage"
}
trap cleanup EXIT
trap 'exit 1' INT HUP TERM

qemu-img convert -f qcow2 -O raw "$disk" "$tmp/disk.raw"
sfdisk --dump "$tmp/disk.raw" > "$tmp/partitions"
geometry() {
  awk -F '[=, ]+' -v type="$1" '
    toupper($0) ~ ("TYPE=" type) { start=$4; sectors=$6; count++ }
    END { if (count != 1 || start !~ /^[0-9]+$/ || sectors !~ /^[0-9]+$/) exit 1; print start, sectors }
  ' "$tmp/partitions"
}
root=$(geometry 0FC63DAF-8483-4772-8E79-3D69D8477DE4) || { echo "Root partition not found" >&2; exit 1; }
esp=$(geometry C12A7328-F81F-11D2-BA4B-00A0C93EC93B) || { echo "EFI partition not found" >&2; exit 1; }
dd if="$tmp/disk.raw" of="$tmp/root.img" bs=512 skip="${root% *}" count="${root#* }" status=none
esp_start=${esp% *}
efi_image=$tmp/disk.raw@@$((esp_start * 512))
mcopy -i "$efi_image" ::/limine/limine.conf "$tmp/limine.conf"
awk '
  /^\/Alpine Linux[[:space:]]*$/ { seen++; in_alpine=1; next }
  /^\// { in_alpine=0 }
  in_alpine && $1 == "cmdline:" { cmdline=$0; count++ }
  END { if (seen != 1 || count != 1) exit 1; print cmdline }
' "$tmp/limine.conf" > "$tmp/cmdline" || { echo "Unexpected Alpine Limine entry" >&2; exit 1; }

mkdir "$tmp/guest"
mount -o loop "$tmp/root.img" "$tmp/guest"
mounted=yes
guest=$tmp/guest
grep -qx 'image=fortis-node-os' "$guest/etc/fortis-image"
if grep -q '^kernel_version=' "$guest/etc/fortis-image"; then
  echo "Use a Node OS disk without a FortisNet kernel already installed" >&2
  exit 2
fi
[ ! -e "$guest/lib/modules/$version" ] || { echo "Kernel already installed: $version" >&2; exit 1; }
tar -xf "$kernel/modules.tar" -C "$guest"
depmod -b "$guest" "$version"
export SOURCE_DATE_EPOCH=1796039728 LC_ALL=C TZ=UTC
mkinitfs -b "$guest" -c "$guest/etc/mkinitfs/mkinitfs.conf" \
  -P "$guest/etc/mkinitfs/features.d" -o "$tmp/initramfs-fortis" "$version"
for key in source_sha256 config_sha256; do
  digest=$(sed -n "s/^$key=//p" "$kernel/kernel.provenance")
  printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$'
  printf 'kernel_%s=%s\n' "$key" "$digest" >> "$guest/etc/fortis-image"
done
printf 'kernel_version=%s\n' "$version" >> "$guest/etc/fortis-image"
umount "$guest"
mounted=no

{
  sed '/^\/Alpine Linux[[:space:]]*$/,$d' "$tmp/limine.conf"
  printf '/FortisNet Linux\n    protocol: linux\n    path: boot():/vmlinuz-fortis\n    module_path: boot():/initramfs-fortis\n'
  cat "$tmp/cmdline"
  printf '\n'
  sed -n '/^\/Alpine Linux[[:space:]]*$/,$p' "$tmp/limine.conf"
} > "$tmp/fortis.conf"
mcopy -i "$efi_image" "$kernel/bzImage" ::/vmlinuz-fortis
mcopy -i "$efi_image" "$tmp/initramfs-fortis" ::/initramfs-fortis
mcopy -o -i "$efi_image" "$tmp/fortis.conf" ::/limine/limine.conf
e2fsck -fn "$tmp/root.img" >/dev/null
dd if="$tmp/root.img" of="$tmp/disk.raw" bs=512 seek="${root% *}" conv=notrunc status=none
qemu-img convert -f raw -O qcow2 -c "$tmp/disk.raw" "$stage"
qemu-img check "$stage"
chmod 644 "$stage"
# Publish without replacing any disk that appeared while this one was built.
ln -- "$stage" "$output"
printf '%s\n' "$output"
