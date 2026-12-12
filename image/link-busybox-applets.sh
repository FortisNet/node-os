#!/bin/sh
# Restore BusyBox links in an installed APK root without running guest code.
set -eu

[ "$#" -eq 1 ] || { echo "Usage: $0 APK_ROOT" >&2; exit 2; }
root=$(CDPATH='' cd -- "$1" && pwd)
[ "$root" != / ] && [ -s "$root/etc/busybox-paths.d/busybox" ] || exit 1

# APK triggers are disabled during assembly. Recreate
# applet links after all package files are in place, preserving their owners.
while IFS= read -r applet; do
  parent=${applet%/*}
  name=${applet##*/}
  case "$parent" in bin|sbin|usr/bin|usr/sbin) ;; *) echo "Invalid BusyBox path: $applet" >&2; exit 1 ;; esac
  case "$name" in ''|.|..) echo "Invalid BusyBox path: $applet" >&2; exit 1 ;; esac
  mkdir -p "$root/$parent"
  if [ ! -e "$root/$applet" ] && [ ! -L "$root/$applet" ]; then
    ln -s /bin/busybox "$root/$applet"
  fi
done < "$root/etc/busybox-paths.d/busybox"
