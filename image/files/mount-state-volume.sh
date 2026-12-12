#!/bin/sh
# An explicitly enabled VM uses a dedicated ext4 volume for Node OS state.
set -eu

state=/var/lib/fortis
mkdir -p "$state"
if ! mountpoint -q "$state"; then
  devices=$(busybox blkid 2>/dev/null | awk '
    /(^|[[:space:]])LABEL="fortis-state"([[:space:]]|$)/ {
      sub(/:$/, "", $1)
      print $1
    }
  ')
  [ -b "$devices" ] || {
    echo 'Attach exactly one ext4 volume labelled fortis-state.' >&2
    exit 1
  }
  # Refuse to hide state already stored on this root disk.
  [ -z "$(ls -A "$state")" ] || { echo 'Fortis state directory is not empty.' >&2; exit 1; }
  mount -t ext4 -o nodev,nosuid "$devices" "$state"
fi

marker=$state/.fortis-state-layout
if [ -f "$marker" ] && [ ! -L "$marker" ]; then
  grep -qx 'fortis-state-v1' "$marker" || { echo 'Unsupported Fortis state volume.' >&2; exit 1; }
else
  contents=$(find "$state" -mindepth 1 -maxdepth 1 ! -name lost+found -print)
  [ -z "$contents" ] || { echo 'A nonempty Fortis state volume needs its layout marker.' >&2; exit 1; }
  (umask 077; printf '%s\n' fortis-state-v1 > "$marker")
fi
