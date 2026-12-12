#!/bin/sh
# Supply the base files formerly installed by alpine-baselayout.
set -eu
[ "$#" -eq 1 ] || { echo "Usage: $0 APK_ROOT" >&2; exit 2; }
root=$(CDPATH='' cd -- "$1" && pwd)
[ "$root" != / ] && [ -f "$root/lib/apk/db/installed" ] || exit 1
files=$(CDPATH='' cd -- "$(dirname -- "$0")/files" && pwd)

cd "$root"
for identity in passwd group shadow; do
  if [ -e "etc/$identity" ] || [ -L "etc/$identity" ]; then
    echo "Package unexpectedly provides etc/$identity" >&2
    exit 1
  fi
done
install -d -m 755 bin boot dev dev/pts dev/shm etc etc/apk etc/profile.d home \
  lib media mnt opt proc run run/lock sbin srv sys usr/bin usr/sbin usr/local/bin \
  usr/local/sbin var/cache var/lib var/log var/spool
install -d -m 0555 var/empty
install -d -m 0700 root
install -d -m 1777 tmp var/tmp

install -m 644 "$files/base-accounts/passwd" etc/passwd
install -m 644 "$files/base-accounts/group" etc/group
awk -F: '{ print $1 ":!::0:::::" }' etc/passwd > etc/shadow
chown 0:42 etc/shadow
chmod 640 etc/shadow
install -m 644 "$files/base-profile" etc/profile
install -m 644 "$files/base-hosts" etc/hosts
install -m 644 "$files/base-services" etc/services
printf 'fortis-node\n' > etc/hostname
printf 'hosts: files dns\n' > etc/nsswitch.conf
printf '/bin/sh\n' > etc/shells
ln -s ../proc/mounts etc/mtab
ln -s ../run var/run
ln -s ../run/lock var/lock
cat > etc/os-release <<'SYSTEM'
NAME="FortisNet Node OS"
ID=fortis-node-os
PRETTY_NAME="FortisNet Node OS"
SYSTEM
