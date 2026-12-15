#!/bin/sh
# Safety checks never contribute observations to the performance dataset.
set -eu
out=$1
for size in leases stress mixed small large; do
  log="$out/test-$size.log"
  "$out/native" "$out/Image" "$out/ramdisk" "kernel,1,$size" >"$log" 2>&1 || { tail -30 "$log"; exit 1; }
  if grep -Ei 'NATIVE-FAIL|BUG:|kernel panic|Oops:|WARNING:|UBSAN:|KASAN:|runtime error:' "$log"; then exit 1; fi
  grep -q 'fortiswire: AEGIS-128L KAT passed' "$log"
  grep -q '^NATIVE-PASS' "$log" || { tail -30 "$log"; exit 1; }
  echo "Checked $size"
done
