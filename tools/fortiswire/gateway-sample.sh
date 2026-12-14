#!/bin/sh
# Run inside one isolated lab gateway, in its own cgroup v2 namespace.
# The counters include helpers, packet processing and all other container work.
set -eu
test "$#" = 1 || exit 2
case "$1" in ''|*[!0-9]*) exit 2 ;; esac
test "$1" -ge 1 && test "$1" -le 86400 || exit 2
test "${FORTIS_DISPOSABLE_LAB:-}" = yes
cg=/sys/fs/cgroup
net=/sys/class/net/fwpoint0
sample() {
  read -r clock unused </proc/uptime
  read -r index <"$net/ifindex"
  read -r field cpu unused <"$cg/cpu.stat"
  test "$field" = usage_usec
  read -r memory <"$cg/memory.current"
  row="$clock,$index,$cpu,$memory"
  for field in rx_bytes tx_bytes rx_packets tx_packets rx_dropped tx_dropped rx_errors tx_errors; do
    read -r value <"$net/statistics/$field"
    row="$row,$value"
  done
  read -r after <"$net/ifindex"
  test "$after" = "$index"
  echo "$row"
}
echo 'uptime_s,ifindex,cpu_us,memory_bytes,rx_bytes,tx_bytes,rx_packets,tx_packets,rx_drops,tx_drops,rx_errors,tx_errors'
sample
first=$index
sleep "$1"
sample
if test "$first" != "$index"; then
  echo 'Tunnel replaced during sample. Discard both rows.' >&2
  exit 1
fi
