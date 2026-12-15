#!/bin/sh
set -eu
out=$1
csv="$out/native.csv"
echo mode,trial,case,inner_size,width,packets,inner_bytes,seconds,gbps,vm_cores,idle_cores,net_cores_per_gbps,process_cores,p50_us,p95_us,p99_us,cgroup_before,cgroup_after,available_before,available_after,rss_before,rss_after,lo_tx_bytes >"$csv"
for trial in 1 2 3; do
  case "$trial" in
    1) modes="kernel wireguard fortiswire" ;;
    2) modes="wireguard fortiswire kernel" ;;
    3) modes="fortiswire kernel wireguard" ;;
  esac
  for size in mixed latency small large; do
    for mode in $modes; do
      log="$out/$mode-$trial-$size.log"
      "$out/native" "$out/Image" "$out/ramdisk" "$mode,$trial,$size" >"$log" 2>&1 || { tail -25 "$log" >&2; exit 1; }
      grep -q 'fortiswire: AEGIS-128L KAT passed' "$log"
      grep -q '^NATIVE-PASS' "$log"
      if grep -E 'NATIVE-FAIL|BUG:|Kernel panic|Oops:|WARNING:' "$log" >&2; then exit 1; fi
      grep "^$mode,$trial," "$log" | tr -d '\r' >>"$csv"
    done
  done
done
test "$(wc -l <"$csv")" -eq 37
cat "$csv"
