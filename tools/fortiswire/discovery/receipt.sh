#!/bin/sh
# Run as root on the gateway. Read one authenticated private monitoring
# result on stdin. Missing input or any error leaves the old proof to expire.
set -eu
set -f
test "$#" = 2
expected=$1
uplink=$2
read -r checked observed free extra
case "$uplink" in ''|*[!a-zA-Z0-9_.-]*|lo|fwpoint*) exit 1;; esac
case "$free" in [0-9]|[12][0-9]|3[0-2]) ;; *) exit 1;; esac
test "$observed" = "$expected" && test -z "$extra" || exit 1
case "$checked" in ''|0*|*[!0-9]*) exit 1;; esac
now=$(date +%s)
test "$checked" -le "$now"
test "$checked" -gt "$((now - 20))"
test "$(id -u)" = 0
test -e /etc/fortis/fortiswire.enabled
pidof fortiswired >/dev/null
test "$(cat "/proc/sys/net/ipv4/conf/$uplink/forwarding")" = 1
test "$(cat /proc/sys/net/ipv4/conf/fwpoint0/forwarding)" = 1
nft list chain inet fortis forward | grep -q 'policy drop'
nft list chain ip fw_exit post | grep -q 'masquerade'
umask 077
tmp=$(mktemp /run/fortiswire-health.XXXXXX)
printf '{"checkedAt":%s,"gateway":true,"forwarding":true,"dns":true,"exit":true,"availableSlots":%s}\n' "$checked" "$free" >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" /run/fortiswire-health.json
