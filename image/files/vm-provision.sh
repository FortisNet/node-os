#!/bin/sh
# Configure the uplink, then apply trusted provider data once.
set -eu
umask 077

provider=nocloud
if [ "$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || true)" = DigitalOcean ]; then
  provider=digitalocean
fi

interface=
if [ -f /etc/fortis/uplink ]; then
  read -r interface </etc/fortis/uplink
elif [ "$provider" = digitalocean ] && [ -e /sys/class/net/eth0/device ]; then
  # DigitalOcean exposes its primary interface as eth0 and can add a VPC NIC.
  interface=eth0
else
  for nic in /sys/class/net/*; do
    [ -e "$nic/device" ] || continue
    [ -z "$interface" ] ||
      { echo 'Multiple uplinks: set /etc/fortis/uplink.' >&2; exit 1; }
    interface=${nic##*/}
  done
fi
case "$interface" in
  ''|.*|*[!A-Za-z0-9_.-]*) echo 'Invalid Fortis uplink.' >&2; exit 1 ;;
esac
[ -d "/sys/class/net/$interface" ] || { echo 'Fortis uplink is absent.' >&2; exit 1; }
if ! ip -4 addr show dev "$interface" scope global | grep -q 'inet '; then
  dhcpcd -4 -q -L -w -t 20 "$interface"
fi

state=/var/lib/cloud
[ ! -f "$state/.bootstrap-complete" ] || exit 0
work=$(mktemp -d /run/fortis-provision.XXXXXXXX)
mounted=no
cleanup() {
  if [ "$mounted" = yes ]; then umount "$work/seed"; fi
  find "$work" -depth -delete
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ "$provider" = digitalocean ]; then
  # Literal link-local IPv4, no proxy, redirects or provider-supplied URL.
  # Keep nc's input open during the request. Closing it early makes the
  # metadata service treat the connection as cancelled.
  {
    printf 'GET /metadata/v1.json HTTP/1.0\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n'
    sleep 6
  } |
    timeout -k 1 7 busybox nc -n -w 5 169.254.169.254 80 |
    head -c 73729 > "$work/metadata"
  /usr/libexec/fortis/fortis-provision "$provider" "$work/metadata" - "$work"
else
  seed=$(findfs LABEL=cidata 2>/dev/null || findfs LABEL=CIDATA 2>/dev/null) ||
    { echo 'No Fortis NoCloud configuration drive was found.' >&2; exit 1; }
  mkdir "$work/seed"
  mount -o ro,nosuid,nodev,noexec "$seed" "$work/seed"
  mounted=yes
  /usr/libexec/fortis/fortis-provision "$provider" "$work/seed/meta-data" "$work/seed/user-data" "$work"
  umount "$work/seed"
  mounted=no
fi

# Stage files beside their final destination so the moves are atomic. SSH is
# started only after provisioning, and a retry does not overwrite a live
# instance's state once the completion marker exists.
[ ! -L /home/alpine ] && [ ! -L /home/alpine/.ssh ]
install -d -m 700 -o 0 -g 0 /home/alpine/.ssh
keyfile=$(mktemp /home/alpine/.ssh/.fortis-keys.XXXXXXXX)
cat "$work/authorized_keys" > "$keyfile"
chown 1000:1000 "$keyfile"
mv -f "$keyfile" /home/alpine/.ssh/authorized_keys
chown 1000:1000 /home/alpine/.ssh
install -m 644 "$work/hostname" /etc/.fortis-hostname
mv -f /etc/.fortis-hostname /etc/hostname
hostname "$(cat /etc/hostname)"

if [ -f "$work/first-boot.conf" ] && [ ! -e /etc/fortis/first-boot.conf ] &&
    [ ! -e /etc/fortis/orchestrator.conf ]; then
  install -m 600 "$work/first-boot.conf" /etc/fortis/.fortis-settings
  mv -f /etc/fortis/.fortis-settings /etc/fortis/first-boot.conf
fi
printf '%s\n' "$provider" > "$state/.autodetect"
touch "$state/.bootstrap-complete"
