#!/bin/sh
# Exercise fresh boot, replacement, and rollback against one disposable state disk.
set -eu
[ "$#" -eq 5 ] || {
  echo "Usage: $0 SOURCE.qcow2 SOURCE_KERNEL REPLACEMENT.qcow2 REPLACEMENT_KERNEL NEW_REPORT_DIR" >&2
  exit 2
}
absolute_file() {
  [ -f "$1" ] || { echo "Missing VM disk: $1" >&2; exit 2; }
  printf '%s/%s\n' "$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd)" "$(basename -- "$1")"
}
source=$(absolute_file "$1")
replacement=$(absolute_file "$3")
[ "$source" != "$replacement" ] || { echo 'Use two independent VM images.' >&2; exit 2; }
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
mkdir -- "$5"
report=$(CDPATH='' cd -- "$5" && pwd)
scratch=$(mktemp -d "$report/.state.XXXXXXXX")
trap 'find "$scratch" -depth -delete' EXIT
trap 'exit 1' HUP INT TERM
disk_tools=$(docker build --platform linux/amd64 -q - < "$here/kernel/Dockerfile.disk")
boot_tools=$(docker build -q - < "$here/kernel/Dockerfile.boot")

boot() {
  disk=$1 version=$2 name=$3 proof=$4
  state=/state/data.ext4
  if [ "$proof" = write-root ]; then state=; fi
  docker run --rm --init --network none \
    -e FORTIS_BOOT_JSON_METADATA=1 -e "FORTIS_BOOT_STATE_DISK=$state" \
    -e "FORTIS_BOOT_STATE_PROOF=$proof" \
    -v "$here:/image:ro" -v "$disk:/disk.qcow2:ro" -v "$report:/reports" -v "$scratch:/state" \
    "$boot_tools" /image/test-boot.sh /disk.qcow2 "$version" bios virtio-blk "/reports/$name"
}
image_value() { sed -n "s/^$1=//p" "$report/$2/health.txt"; }
identity() { sed -n 's/.*"identity":\({[^}]*}\).*/\1/p' "$report/$1/health.txt"; }

if [ -n "${FORTIS_MIGRATION_SOURCE:-}" ]; then
  single_disk=$(absolute_file "$FORTIS_MIGRATION_SOURCE")
  boot "$single_disk" "${FORTIS_MIGRATION_KERNEL:-$2}" single-disk write-root
  "$here/migrate-vm-state.sh" "$report/single-disk/booted-source.qcow2" "$scratch/data.ext4" 512
  boot "$source" "$2" source verify
  [ "$(identity single-disk)" = "$(identity source)" ] ||
    { echo 'Node identity changed during state migration.' >&2; exit 1; }
else
  docker run --rm --platform linux/amd64 --network none -v "$scratch:/state" "$disk_tools" sh -ec '
    truncate -s 512M /state/data.ext4
    mke2fs -q -t ext4 -F -L fortis-state /state/data.ext4
  '
  boot "$source" "$2" source write
fi
boot "$replacement" "$4" replacement replace
[ "$(image_value apk replacement)" = absent ] ||
  { echo 'The replacement image still has on-host APK.' >&2; exit 1; }
boot "$source" "$2" rollback rollback
original_identity=$(identity source)
if [ -z "$original_identity" ] || [ "$original_identity" != "$(identity replacement)" ] ||
  [ "$original_identity" != "$(identity rollback)" ]; then
  echo 'Node identity changed during replacement or rollback.' >&2
  exit 1
fi
if [ "$(image_value boot_id source)" = "$(image_value boot_id replacement)" ] ||
  [ "$(image_value boot_id replacement)" = "$(image_value boot_id rollback)" ] ||
  [ "$(image_value kernel_root_partuuid source)" = "$(image_value kernel_root_partuuid replacement)" ]; then
  echo 'The test did not observe distinct guest boots and root disks.' >&2
  exit 1
fi

docker run --rm --platform linux/amd64 --network none -v "$scratch:/state:ro" \
  "$disk_tools" e2fsck -fn /state/data.ext4 > "$report/state-fsck.txt"
printf 'Replacement and rollback preserved the identity, migrated state, and a write made by the APK-free replacement.\n' |
  tee "$report/summary.txt"
