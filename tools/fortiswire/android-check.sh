# Sourced by staging-test.sh for its disposable Android emulator only.
probe() {
  probe_pkg=io.fortisnet.probe
  device shell am force-stop "$probe_pkg" </dev/null
  device shell run-as "$probe_pkg" rm -f files/result files/timing </dev/null
  device shell am start -W -n "$probe_pkg/.Check" --es expected "$peer" </dev/null >/dev/null
  result=
  for n in $(seq 1 48); do
    result=$(device shell run-as "$probe_pkg" cat files/result </dev/null 2>/dev/null || true)
    if test -n "$result"; then break; fi
    sleep .2
  done
  timing=$(device shell run-as "$probe_pkg" cat files/timing </dev/null 2>/dev/null || true)
  echo "Independent Android app: $result (expected $1) $timing"
  device shell am start -n "$package/.MainActivity" </dev/null >/dev/null
  test "$result" = "$1"
}

verify_recovery() {
  probe EXIT_MATCH
  before=$(device shell ip addr show tun0 </dev/null | head -1 | cut -d: -f1)
  remote "doas -n touch $dir/pause" </dev/null
  sleep 7
  remote "doas -n test -e $dir/paused" </dev/null
  probe TIMEOUT
  remote "doas -n rm $dir/pause" </dev/null
  for attempt in $(seq 1 7); do
    sleep 2
    if probe EXIT_MATCH; then
      test -n "$before" && test "$before" = "$(device shell ip addr show tun0 </dev/null | head -1 | cut -d: -f1)" || return 1
      echo 'Recovered through the original Android TUN.'
      return 0
    fi
    test "$result" = TIMEOUT || return 1
  done
  return 1
}

# The Android TUN survives reconnects, so also verify the gateway saw no
# new authenticated session during the measurement.
verify_stability() {
  initial=$(grep -c '^Private point active$' "$tmp/server.log")
  test "$initial" -gt 0
  for sample in 1 2 3 4 5; do
    if test "$sample" != 1; then sleep 6; fi
    if ! probe EXIT_MATCH; then
      echo "Sample $sample failed. Initial sessions $initial, current $(grep -c '^Private point active$' "$tmp/server.log")." >&2
      return 1
    fi
    test "$initial" = "$(grep -c '^Private point active$' "$tmp/server.log")" || {
      echo "Gateway session changed during sample $sample" >&2
      return 1
    }
  done
  echo 'Five independent exit checks passed on one authenticated session.'
}
