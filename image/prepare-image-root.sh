#!/bin/sh
# Supply the instance defaults that the cloud seed and APK scripts used to
# provide. The caller has already verified and installed the locked packages.
set -eu

[ "$#" -eq 3 ] || { echo "Usage: $0 APK_ROOT ARCHITECTURE USE_OPENRC" >&2; exit 2; }
root=$(CDPATH='' cd -- "$1" && pwd)
if [ "$root" = / ] || [ ! -f "$root/lib/apk/db/installed" ]; then
  echo "Expected an installed APK root: $root" >&2
  exit 1
fi
case "$2" in x86_64|aarch64) ;; *) echo "Unsupported architecture: $2" >&2; exit 2 ;; esac
umask 022

# These IDs match the seeded images. The root already has base accounts.
# The service users below normally come from package install scripts.
identities="$(dirname -- "$0")/files/container-accounts"
for file in passwd group; do
  awk -F: 'seen_name[$1]++ || seen_id[$3]++ { exit 1 }' \
    "$root/etc/$file" "$identities/$file" ||
    { echo "Conflicting identities in etc/$file" >&2; exit 1; }
done
cat "$identities/passwd" >> "$root/etc/passwd"
cat "$identities/group" >> "$root/etc/group"
# Keep the seeded operator membership and doas policy.
group="$root/etc/group"
sed 's/^wheel:x:10:root$/wheel:x:10:root,alpine/' "$group" > "$root/etc/.group"
cat "$root/etc/.group" > "$group"
rm -- "$root/etc/.group"
mkdir -p "$root/etc/doas.d"
printf 'permit nopass :wheel\n' > "$root/etc/doas.d/wheel.conf"

shadow=$root/etc/shadow
work=$(mktemp "$root/etc/.shadow.XXXXXXXX")
trap 'rm -f -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
# Ensure root is locked even if the base came from alpine-baselayout-data.
awk -F: 'BEGIN { OFS=":" } $1 == "root" { $2="!*" } { print }' "$shadow" > "$work"
awk -F: '{ password=($1=="alpine" ? "*" : "!"); print $1 ":" password "::0:::::" }' "$identities/passwd" >> "$work"
chown 0:42 "$work"
chmod 640 "$work"
mv -f -- "$work" "$shadow"

mkdir -p "$root/home/alpine"
if [ "$3" = yes ]; then
  mkdir -p "$root/etc/runlevels/boot" "$root/etc/runlevels/default"
fi
chown 1000:1000 "$root/home/alpine"
chmod 2755 "$root/home/alpine"
printf '%s\n' "$2" > "$root/etc/apk/arch"

# Restore the privileged applets linked by the BusyBox package trigger.
[ -x "$root/bin/bbsuid" ] || { echo 'Missing /bin/bbsuid' >&2; exit 1; }
for applet in bin/su bin/umount usr/bin/crontab usr/bin/passwd usr/bin/traceroute usr/bin/traceroute6 usr/bin/vlock; do
  if [ ! -e "$root/$applet" ] && [ ! -L "$root/$applet" ]; then
    ln -s /bin/bbsuid "$root/$applet"
  fi
done
"$(dirname -- "$0")/link-busybox-applets.sh" "$root"
