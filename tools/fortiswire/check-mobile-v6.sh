#!/bin/sh
# Called by the local FortisLab launcher, after the operator grants VPN consent.
set -eu
test "$#" = 2
test "${FW_EMULATOR:-}" = emulator-5584
gateway=$1
backend=$2
device() { adb -s "$FW_EMULATOR" "$@"; }
device emu avd name | tr -d '\r' | grep -qx FortisLab
test "$(device shell getprop ro.hardware | tr -d '\r')" = ranchu
device shell run-as io.fortisnet.fortis_vpn test -f no_backup/wire/dual
probe() { device shell run-as io.fortisnet.probe "$@"; }
client_index() { device shell ip addr show tun0 | awk -F: 'NR==1 { print $1 }'; }
gateway_index() { docker exec "$gateway" cat /sys/class/net/fwpoint0/ifindex; }
sessions() { docker exec "$gateway" grep -c '^Private point active$' server.log; }
connections() { docker exec "$backend" awk '/^One TCP connection accepted$/ {n++} END {print n+0}' /tmp/echo.log; }
packets() {
  docker exec "$gateway" nft list counter inet fortis "$1" | awk '/packets/ {print $2}'
}
initial_in=$(packets ipv6_in)
initial_out=$(packets ipv6_out)
index=$(client_index)
peer=$(gateway_index)
test -n "$index" && test -n "$peer" || exit 1
accepted=$(connections)
device shell am force-stop io.fortisnet.probe
probe rm -f files/result files/timing files/progress
device shell am start -W -n io.fortisnet.probe/.Check --ez dual true --ez stream true
# Count a replacement only after the stream has exchanged verified bytes.
for i in $(seq 1 25); do
  if probe test -s files/progress; then break; fi
  if probe test -s files/result; then break; fi
  sleep .5
done
if ! probe test -s files/progress; then
  probe cat files/result files/timing || true
  echo 'No verified TCP exchange' >&2
  exit 1
fi
before=$(sessions)
test "$before" -gt 0
echo 'TCP stream established. Checking one session replacement over 235 seconds.'
replaced=
for i in $(seq 1 130); do
  if probe test -s files/result; then break; fi
  test "$index" = "$(client_index)" && test "$peer" = "$(gateway_index)" || exit 1
  if test -z "$replaced" && test "$(sessions)" -gt "$before"; then
    replaced=$(probe cat files/progress | tr -d '\r')
  fi
  sleep 2
done
outcome=$(probe cat files/result | tr -d '\r')
echo "$outcome"
probe cat files/timing
echo
test "$outcome" = STREAM6_OK
test -n "$replaced" && test "$(probe cat files/progress | tr -d '\r')" -gt "$replaced" || exit 1
test "$index" = "$(client_index)" && test "$peer" = "$(gateway_index)" || exit 1
test "$(connections)" -eq "$((accepted + 1))"
test "$(packets ipv6_in)" -gt "$initial_in"
test "$(packets ipv6_out)" -gt "$initial_out"
for name in ipv6_in ipv6_out; do
  docker exec "$gateway" nft list counter inet fortis "$name" | grep -E 'packets [1-9][0-9]* '
done
echo "One Android TCP stream crossed authenticated replacement on interfaces $index and $peer"
