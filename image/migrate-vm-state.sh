#!/bin/sh
# Copy state from a shut-down, standalone Fortis VM into a new ext4 disk.
set -eu
format=qcow2
if [ "${1:-}" = --raw ]; then
  format=raw
  shift
fi
[ "$#" -eq 3 ] || {
  echo "Usage: $0 [--raw] STOPPED_DISK NEW_STATE.ext4 SIZE_MIB" >&2
  exit 2
}
input=$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd)/$(basename -- "$1")
output_dir=$(CDPATH='' cd -- "$(dirname -- "$2")" && pwd)
output=$output_dir/$(basename -- "$2")
if [ ! -f "$input" ] || [ -e "$output" ] || [ -L "$output" ]; then
  echo 'Use an existing source disk and a new output file.' >&2
  exit 2
fi
case "$3" in ''|*[!0-9]*) echo 'SIZE_MIB must be a positive integer.' >&2; exit 2 ;; esac
[ "$3" -gt 0 ] || exit 2
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d "$output_dir/.fortis-migrate.XXXXXXXX")
trap 'find "$scratch" -depth -delete' EXIT
trap 'exit 1' HUP INT TERM
tools=$(docker build -q - < "$here/kernel/Dockerfile.disk")

docker run --rm --privileged --network none -v "$input:/source.disk:ro" -v "$scratch:/work" \
  -e "SOURCE_FORMAT=$format" -e "STATE_SIZE=$3" "$tools" sh -ec '
  cd /work
  scratch=$(mktemp -d)
  loop=
  cleanup() {
    umount "$scratch/target" 2>/dev/null || true
    umount "$scratch/source" 2>/dev/null || true
    if [ -n "$loop" ]; then losetup -d "$loop"; fi
  }
  trap cleanup EXIT
  mkdir "$scratch/source" "$scratch/target"
  disk=/source.disk
  if [ "$SOURCE_FORMAT" = qcow2 ]; then
    qemu-img info --output=json -f qcow2 "$disk" | python3 -c '"'"'
import json, sys
if "backing-filename" in json.load(sys.stdin):
    sys.exit("Export a standalone QCOW2 before migrating.")
'"'"'
    qemu-img convert -f qcow2 -O raw "$disk" "$scratch/root.raw"
    disk=$scratch/root.raw
  else
    format=$(qemu-img info --output=json "$disk" | python3 -c '"'"'import json,sys; print(json.load(sys.stdin)["format"])'"'"')
    [ "$format" = raw ] || { echo "--raw requires a raw disk export." >&2; exit 1; }
  fi
  offset=$(sfdisk --json "$disk" | python3 -c '"'"'
import json, sys
table = json.load(sys.stdin)["partitiontable"]
roots = [p for p in table["partitions"] if p["type"].lower() == "0fc63daf-8483-4772-8e79-3d69d8477de4"]
if table["label"] != "gpt" or len(roots) != 1:
    sys.exit("Expected a Fortis VM GPT disk with exactly one Linux root partition.")
print(roots[0]["start"] * table["sectorsize"])
'"'"')
  source_loop=$(losetup -f)
  losetup -r -o "$offset" "$source_loop" "$disk"
  loop=$source_loop
  if dumpe2fs -h "$loop" 2>/dev/null | grep -Eq "^Filesystem features: .*needs_recovery"; then
    echo "The source needs journal recovery. Boot it and shut it down cleanly first." >&2
    exit 1
  fi
  e2fsck -fn "$loop"
  mount -t ext4 -o ro,noload "$loop" "$scratch/source"
  metadata="$scratch/source/etc/fortis-image"
  state="$scratch/source/var/lib/fortis"
  grep -qx "image=fortis-node-os" "$metadata"
  if grep -q "^vm_state_volume=" "$metadata" || [ -e "$state/.fortis-state-layout" ] ||
    [ -L "$state/.fortis-state-layout" ]; then
    echo "This image already uses a separate state volume." >&2
    exit 1
  fi
  [ "$(realpath "$state")" = "$state" ] && [ -d "$state/data" ] || {
    echo "The source has no initialized Node OS state." >&2
    exit 1
  }
  umask 077
  truncate -s "${STATE_SIZE}M" state.ext4
  mke2fs -q -t ext4 -F -L fortis-state state.ext4
  mount -t ext4 -o loop state.ext4 "$scratch/target"
  cp -a --preserve=mode,ownership,timestamps,links,xattr "$state/." "$scratch/target/"
  (umask 077; printf "%s\n" fortis-state-v1 > "$scratch/target/.fortis-state-layout")
  umount "$scratch/target"
  e2fsck -fn state.ext4
'
# Link into place atomically. A concurrent output at the same path wins.
python3 -c 'import os, sys; os.link(sys.argv[1], sys.argv[2])' "$scratch/state.ext4" "$output"
printf 'Created %s\n' "$output"
