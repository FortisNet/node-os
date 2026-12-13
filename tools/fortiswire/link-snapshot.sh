#!/bin/sh
# Read-only snapshots inside the test gateway. No addresses or flow data.
set -eu
test "$#" -gt 0 || exit 2
echo 'uptime_s,device,ifindex,mtu,rx_queues,tx_queues,rx_packets,tx_packets,rx_bytes,tx_bytes,rx_dropped,tx_dropped,rx_errors,tx_errors'
for name do
  case "$name" in ''|*[!a-zA-Z0-9_-]*) exit 2 ;; esac
  base=/sys/class/net/$name
  read -r uptime unused </proc/uptime
  read -r index <"$base/ifindex"
  read -r mtu <"$base/mtu"
  set -- "$base"/queues/rx-*
  test -d "$1" || exit 1
  rx=$#
  set -- "$base"/queues/tx-*
  test -d "$1" || exit 1
  row="$uptime,$name,$index,$mtu,$rx,$#"
  for field in rx_packets tx_packets rx_bytes tx_bytes rx_dropped tx_dropped rx_errors tx_errors; do
    read -r value <"$base/statistics/$field"
    row="$row,$value"
  done
  read -r after <"$base/ifindex"
  test "$index" = "$after" || exit 1
  echo "$row"
done
