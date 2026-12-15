#!/bin/sh
# Disposable QEMU only. No NICs, shared folders or persistent guest state.
set -eu
umask 077
test "$#" = 3
flag=
cpu=max
case "$3" in
  tun|kernel) order=$3 ;;
  disabled) order=gated; flag=fortiswire=off ;;
  no-aes) order=gated; cpu=max,-aes ;;
  *) exit 2 ;;
esac
vpn=$(cd "$1" && pwd)
out=$(cd "$2" && pwd)
guest=$(mktemp -d)
trap 'rm -rf "$guest"' EXIT
mkdir -p "$guest/root/dev" "$guest/root/proc" "$guest/root/tmp" "$guest/ca"
(cd "$guest/ca" && sh "$vpn/tests/credentials.sh")
for file in ca.pem server.key server.pem client.key client.pem; do cp "$guest/ca/$file" "$guest/root/"; done
cp "$out/guest-init" "$guest/root/init"
docker run --rm --network none -v "$guest:/guest" fw-lab-cross:local sh -ec '
  truncate -s 96M /guest/test.raw
  mkfs.ext4 -q -F -d /guest/root /guest/test.raw'
docker run --rm --network none --cap-drop ALL -v "$out/bzImage:/kernel:ro" \
 -v "$guest/test.raw:/disk:ro" fw-lab-qemu:local timeout 100 qemu-system-x86_64 \
 -machine q35 -cpu "$cpu" -smp 2 -m 1024 -nic none -nographic -no-reboot \
 -drive file=/disk,format=raw,if=virtio,snapshot=on -kernel /kernel \
 -append "root=/dev/vda rw console=ttyS0 init=/init panic=1 $flag fwlab_order=$order" \
 >"$out/guest.log" 2>&1 || { tail -40 "$out/guest.log"; exit 1; }
if grep -E 'BUG:|Kernel panic|WARNING:|Oops:' "$out/guest.log"; then exit 1; fi
if test "$3" = disabled || test "$3" = no-aes; then
  grep -Fq 'FWLAB-ABSENT' "$out/guest.log"
  if grep -E 'fortiswire:|FWLAB-RTT|FWLAB-PASS|FWLAB-FAIL' "$out/guest.log"; then exit 1; fi
  echo "FWLAB-GATED $3"
  exit 0
fi
if grep -F 'FWLAB-FAIL' "$out/guest.log"; then exit 1; fi
test "$(grep -c '^FWLAB-RTT,' "$out/guest.log")" = 4
grep -F 'fortiswire: AEGIS-128L KAT passed' "$out/guest.log"
grep -F 'FWLAB-RTT,' "$out/guest.log"
grep -F "FWLAB-GATEWAY-PASS" "$out/guest.log"
grep -F 'FWLAB-PASS'  "$out/guest.log"
