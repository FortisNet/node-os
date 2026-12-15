#!/bin/sh
# Isolated launcher only. Verify Android keeps its own VPN route through suspension.
set -eu
test "$#" = 1
test "${FW_EMULATOR:-}" = emulator-5584
gateway=$1
device() { adb -s "$FW_EMULATOR" "$@" </dev/null; }
device emu avd name | tr -d '\r' | grep -qx FortisLab
test "$(device shell getprop ro.hardware | tr -d '\r')" = ranchu
app=io.fortisnet.vpn
probe=io.fortisnet.probe
device shell run-as "$app" test -f no_backup/wire/public
device shell run-as "$app" test -f no_backup/wire/handover
docker exec "$gateway" sh -ec '
  test "$FORTIS_DISPOSABLE_LAB" = yes && test "$FW_SHARED_GATEWAY" = yes &&
  test -d /sys/class/net/fwpoint0 && test ! -e revoked-1'
dual=false
if device shell run-as "$app" test -f no_backup/wire/dual; then dual=true; fi
interface() { device shell ip addr show tun0 | awk -F: 'NR==1 {print $1}'; }
grants() { docker exec "$gateway" grep -c '^Private point active$' server.log; }
initial=$(interface)
test -n "$initial"
check_route() {
  test "$(interface)" = "$initial"
  device shell am force-stop "$probe"
  device shell run-as "$probe" rm -f files/result files/timing
  device shell am start -W -n "$probe/.Check" --ez dual "$dual" --ez publicTcp true >/dev/null
  for _ in $(seq 1 40); do
    if device shell run-as "$probe" test -s files/result; then break; fi
    sleep .25
  done
  result=$(device shell run-as "$probe" cat files/result | tr -d '\r')
  test "$(interface)" = "$initial"
  echo "tun0 index $initial, $result"
  test "$result" = "$1"
}
check_route TCP80_OK
before=$(grants)
if test "${FW_RADIO_OUTAGE:-no}" = yes; then
  # Only change the disposable emulator. Preserve the initial radio state.
  test "$(device shell settings get global airplane_mode_on | tr -d '\r')" = 0
  restore() { device shell cmd connectivity airplane-mode disable; }
  trap restore EXIT
  trap 'exit 1' INT TERM HUP
  device shell cmd connectivity airplane-mode enable
  # Longer than all four backoffs plus four six-second handshakes.
  sleep 50
  test "$(device shell settings get global airplane_mode_on | tr -d '\r')" = 1
  docker exec "$gateway" test ! -d /sys/class/net/fwpoint0
  check_route TCP80_FAILED
  test "$(grants)" = "$before"
  if test -n "${FW_SWITCH_FILE:-}"; then touch "$FW_SWITCH_FILE"; fi
  restore
  trap - EXIT INT TERM HUP
else
  # Remove only the suspension created by this check.
  docker exec "$gateway" sh -ec 'set -C; : > revoked-1'
  trap 'docker exec "$gateway" rm -f revoked-1' EXIT
  trap 'exit 1' INT TERM HUP
  for _ in $(seq 1 30); do
    if docker exec "$gateway" test ! -d /sys/class/net/fwpoint0; then break; fi
    sleep .1
  done
  docker exec "$gateway" test ! -d /sys/class/net/fwpoint0
  check_route TCP80_FAILED
  test "$(grants)" = "$before"
  docker exec "$gateway" rm revoked-1
  trap - EXIT INT TERM HUP
fi
for _ in $(seq 1 120); do
  test "$(grants)" -gt "$before" && break
  sleep .5
done
test "$(grants)" -gt "$before"
check_route TCP80_OK
device shell am start -n "$app/.MainActivity" >/dev/null
echo 'A new authenticated session restored TCP on the original Android interface.'
