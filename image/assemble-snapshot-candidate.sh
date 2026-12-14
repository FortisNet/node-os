#!/bin/sh
# Run inside the disk tools container with --network none. Disk candidates
# need mount privileges. The input seed is a previously built Node OS image.
set -eu

[ "$#" -eq 6 ] || [ "$#" -eq 7 ] || {
  echo "Usage: $0 ARCH SNAPSHOT APK_PUBLIC_KEY VENDOR_APK_KEYS SEED NEW_OUTPUT [NATIVE_LIMINE_ARTIFACTS]" >&2
  exit 2
}
architecture=$1 snapshot=$2 public_key=$3 vendor_keys=$4 seed=$5 output=$6 native_limine=${7:-}
case "$architecture" in x86_64|aarch64) ;; *) exit 2 ;; esac
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
mounted=no
cleanup() {
  if [ "$mounted" = yes ]; then umount "$work/seed" || return; fi
  find "$work" -depth -delete
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

mkdir "$work/seed" "$work/verified"
"$here/install-signed-root.sh" "$snapshot" "$public_key" "$architecture" \
  "$here/package-locks/$architecture.tsv" "$work/verified" "$vendor_keys"

if [ "$architecture" = x86_64 ]; then
  qemu-img convert -f qcow2 -O raw "$seed" "$work/disk.raw"
  sfdisk --dump "$work/disk.raw" > "$work/partitions"
  geometry() { awk -F '[=, ]+' -v type="$1" 'toupper($8)==type {print $4,$6}' "$work/partitions"; }
  root=$(geometry 0FC63DAF-8483-4772-8E79-3D69D8477DE4)
  esp=$(geometry C12A7328-F81F-11D2-BA4B-00A0C93EC93B)
  root_start=${root% *}
  root_size=${root#* }
  esp_start=${esp% *}
  dd if="$work/disk.raw" of="$work/root.img" bs=512 skip="$root_start" count="$root_size" status=none
  mount -o loop "$work/root.img" "$work/seed"
  mounted=yes
else
  tar -xf "$seed" -C "$work/seed"
fi
"$here/apply-snapshot-root.sh" "$work/seed" "$work/verified"
printf 'apk_snapshot=staged-candidate\n' >> "$work/seed/etc/fortis-image"
mkdir -- "$output"
tar -C "$work/seed" --numeric-owner --exclude=./boot --exclude=./lib/modules --exclude=./usr/lib/modules \
  -cf "$output/rootfs.tar" .
if [ "$architecture" = x86_64 ]; then
  boot=$work/verified/usr/lib/fortis/kernel
  (cd "$boot"; sha256sum -c SHA256SUMS)
  efi=$work/disk.raw@@$((esp_start * 512))
  mcopy -o -i "$efi" "$boot/bzImage" ::/vmlinuz-fortis
  firmware=$work/verified/usr/share/limine
  mcopy -o -i "$efi" "$firmware/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
  mcopy -o -i "$efi" "$firmware/limine-bios.sys" ::/limine/limine-bios.sys
  limine=$work/verified/usr/bin/limine
  if [ -n "$native_limine" ]; then
    # Use the matching native utility when assembling on an ARM host.
    [ "$(awk '{print $2}' "$native_limine/SHA256SUMS")" =       "$(printf '%s\n' limine.tar limine.provenance)" ]
    (cd "$native_limine"; sha256sum -c SHA256SUMS)
    mkdir "$work/limine"
    tar -xf "$native_limine/limine.tar" -C "$work/limine"
    cmp "$work/limine/usr/share/limine/BOOTX64.EFI" "$firmware/BOOTX64.EFI"
    cmp "$work/limine/usr/share/limine/limine-bios.sys" "$firmware/limine-bios.sys"
    "$work/limine/usr/bin/limine" bios-install "$work/disk.raw" 2
  else
    "$work/verified/lib/ld-musl-x86_64.so.1" "$limine" bios-install "$work/disk.raw" 2
  fi
  umount "$work/seed"
  mounted=no
  e2fsck -fn "$work/root.img"
  dd if="$work/root.img" of="$work/disk.raw" bs=512 seek="$root_start" conv=notrunc status=none
  qemu-img convert -f raw -O qcow2 -c "$work/disk.raw" "$output/disk.qcow2"
  qemu-img check "$output/disk.qcow2"
fi
