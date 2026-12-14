#!/bin/sh
# Read an already assembled Node OS disk and verified kernel build outputs.
# Assemble a disk whose kernel mounts its root partition directly.
# Leave the input disk untouched. Run as root on Linux with
# the tools in Dockerfile.disk. Optional Limine files come from the signed
# package and must include the native x86_64 Limine installation utility.
set -eu

[ "$#" -eq 3 ] || [ "$#" -eq 4 ] ||
  { echo "Usage: $0 ORIGINAL.qcow2 KERNEL_DIRECTORY NEW.qcow2 [LIMINE_DIRECTORY]" >&2; exit 2; }
disk=$1
kernel=$2
output=$3
limine=${4:-}
[ -f "$disk" ] && [ -d "$kernel" ] || exit 2
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "Disk already exists: $output" >&2
  exit 2
fi
(
  cd -- "$kernel"
  if [ "$(awk '{print $2}' SHA256SUMS)" != "$(printf '%s\n' bzImage kernel.release kernel.provenance)" ]; then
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
partition() {
  awk -F '[=, ]+' -v type="$1" '
    toupper($7) == "TYPE" && toupper($8) == type {
      start=$4; sectors=$6; uuid=tolower($10); count++
    }
    END {
      if (count != 1 || start !~ /^[0-9]+$/ || sectors !~ /^[0-9]+$/) exit 1
      print start, sectors, uuid
    }
  ' "$tmp/partitions"
}
root=$(partition 0FC63DAF-8483-4772-8E79-3D69D8477DE4) || { echo "Root partition not found" >&2; exit 1; }
esp=$(partition C12A7328-F81F-11D2-BA4B-00A0C93EC93B) || { echo "EFI partition not found" >&2; exit 1; }
partuuid=${root##* }
printf '%s\n' "$partuuid" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' ||
  { echo "Root partition has no valid GPT UUID" >&2; exit 1; }
root_geometry=${root% *}
root_start=${root_geometry% *}
root_sectors=${root_geometry#* }
dd if="$tmp/disk.raw" of="$tmp/root.img" bs=512 skip="$root_start" count="$root_sectors" status=none
esp_start=${esp%% *}
efi_image=$tmp/disk.raw@@$((esp_start * 512))
mcopy -i "$efi_image" ::/limine/limine.conf "$tmp/limine.conf"
awk -v uuid="$partuuid" '
  /^\/Alpine Linux[[:space:]]*$/ { seen++; in_alpine=1; next }
  /^\// { in_alpine=0 }
  in_alpine && $1 == "cmdline:" {
    count++
    cmdline="    cmdline: root=PARTUUID=" uuid " rootfstype=ext4 rootwait"
    for (i=2; i<=NF; i++) {
      if ($i ~ /^root=/) { if ($i == "root=LABEL=/") roots++; continue }
      if ($i ~ /^(modules|autodetect_serial)=/) continue
      cmdline=cmdline " " $i
    }
  }
  END { if (seen != 1 || count != 1 || roots != 1) exit 1; print cmdline }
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
# The bootloader and OpenRC must refer to the same GPT root partition.
awk -v uuid="$partuuid" '
  $1 == "LABEL=/" && $2 == "/" && $3 == "ext4" { sub(/LABEL=\//, "PARTUUID=" uuid); roots++ }
  { print }
  END { if (roots != 1) exit 1 }
' "$guest/etc/fstab" > "$tmp/fstab"
cat "$tmp/fstab" > "$guest/etc/fstab"
for key in source_sha256 config_sha256; do
  digest=$(sed -n "s/^$key=//p" "$kernel/kernel.provenance")
  printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$'
  printf 'kernel_%s=%s\n' "$key" "$digest" >> "$guest/etc/fortis-image"
done
printf 'kernel_version=%s\nkernel_root_partuuid=%s\n' "$version" "$partuuid" >> "$guest/etc/fortis-image"
umount "$guest"
mounted=no

{
  sed '/^\/Alpine Linux[[:space:]]*$/,$d' "$tmp/limine.conf"
  printf '/FortisNet Linux\n    protocol: linux\n    path: boot():/vmlinuz-fortis\n'
  cat "$tmp/cmdline"
} > "$tmp/fortis.conf"
mdel -i "$efi_image" ::/vmlinuz-virt ::/initramfs-virt '::/config-*-virt' '::/System.map-*-virt'
mcopy -i "$efi_image" "$kernel/bzImage" ::/vmlinuz-fortis
mcopy -o -i "$efi_image" "$tmp/fortis.conf" ::/limine/limine.conf
e2fsck -fn "$tmp/root.img" >/dev/null
dd if="$tmp/root.img" of="$tmp/disk.raw" bs=512 seek="$root_start" conv=notrunc status=none
if [ -n "$limine" ]; then
  mcopy -o -i "$efi_image" "$limine/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
  mcopy -o -i "$efi_image" "$limine/limine-bios.sys" ::/limine/limine-bios.sys
  if [ -x "$limine/ld-musl-x86_64.so.1" ]; then
    "$limine/ld-musl-x86_64.so.1" "$limine/limine" bios-install "$tmp/disk.raw" 2
  else
    "$limine/limine" bios-install "$tmp/disk.raw" 2
  fi
fi
qemu-img convert -f raw -O qcow2 -c "$tmp/disk.raw" "$stage"
qemu-img check "$stage"
chmod 644 "$stage"
# Publish without replacing any disk that appeared while this one was built.
ln -- "$stage" "$output"
printf '%s\n' "$output"
