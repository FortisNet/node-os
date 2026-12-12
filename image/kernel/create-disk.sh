#!/bin/sh
# Pack a new GPT disk from the signed-package root with no loop mounts.
set -eu

[ "$#" -eq 4 ] || { echo "Usage: $0 ROOT KERNEL LIMINE NEW_QCOW2" >&2; exit 2; }
root=$1
kernel=$2
limine=$3
output=$4
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "Disk already exists: $output" >&2
  exit 1
fi
work=$(mktemp -d)
stage=$(mktemp "$(dirname -- "$output")/.fortis-disk.XXXXXXXX")
trap 'rm -rf -- "$work"; rm -f -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
raw=$work/disk.raw
esp=$work/esp.img
root_image=$work/root.img
efi=$work/efi
mkdir "$efi"
truncate -s 512M "$raw"
# Reserve a BIOS boot partition for Limine's GPT stages. Put root last so
# fortis-grow-root can extend it on the larger provisioned volume.
sfdisk "$raw" <<'END'
label: gpt
unit: sectors

start=2048, size=2048, type=21686148-6449-6E6F-744E-656564454649, name="BIOS boot"
start=4096, size=262144, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
start=266240, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="fortis-root"
END
geometry=$(sfdisk --json "$raw" | python3 -c '
import json
import sys
table = json.load(sys.stdin)["partitiontable"]
bios, esp, root = table["partitions"]
if (table["label"] != "gpt" or table["sectorsize"] != 512
        or bios["start"] != 2048 or bios["size"] != 2048
        or bios["type"].upper() != "21686148-6449-6E6F-744E-656564454649"
        or esp["start"] != bios["start"] + bios["size"] or esp["size"] != 262144
        or esp["type"].upper() != "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
        or root["type"].upper() != "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
        or root["start"] != esp["start"] + esp["size"]
        or not 0 <= table["lastlba"] + 1 - root["start"] - root["size"] < 2048):
    sys.exit("Unexpected GPT layout.")
print(esp["start"], esp["size"], root["start"], root["size"], root["uuid"].lower())
')
read -r esp_start esp_size root_start root_size partuuid <<END
$geometry
END
"$(dirname -- "$0")/prepare-vm-root.sh" "$root" "$efi" "$partuuid" "$kernel" "$limine"
truncate -s "$((esp_size * 512))" "$esp"
mformat -i "$esp" -F -v EFI ::
mcopy -s -i "$esp" "$efi/EFI" "$efi/limine" "$efi/vmlinuz-fortis" ::/
truncate -s "$((root_size * 512))" "$root_image"
mke2fs -q -t ext4 -F -L / -d "$root" "$root_image"
e2fsck -fn "$root_image"
dd if="$esp" of="$raw" bs=512 seek="$esp_start" conv=notrunc status=none
dd if="$root_image" of="$raw" bs=512 seek="$root_start" conv=notrunc status=none
"$root/lib/ld-musl-x86_64.so.1" "$limine/limine" bios-install "$raw" 1
sfdisk --verify "$raw"
qemu-img convert -f raw -O qcow2 -c "$raw" "$stage"
qemu-img check "$stage"
chmod 644 "$stage"
ln -- "$stage" "$output"
