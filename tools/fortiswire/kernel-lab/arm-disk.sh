#!/bin/sh
set -eu
out=$1
cp arm-init "$out/root/init"
chmod 755 "$out/root/init"
date +%s >"$out/root/boot-time"
cat >"$out/root/work/up.sh" <<'END'
set -eu
for i in 1 2; do
  ip addr add 192.0.2.$i/32 dev lab$i
  ip link set lab$i up
  ip route add 192.0.2.$((3-i))/32 dev lab$i
done
END
cat >"$out/root/work/verify.sh" <<'END'
set -eu
for i in 1 2; do
  wg show lab$i transfer | awk '$2>1000 && $3>1000{ok=1} END{exit !ok}'
done
END
docker run --rm --network none -v "$out:/out" fw-lab-cross:local sh -ec '
 cd /out/root
 find . -print0 | cpio --null -o --owner=0:0 -H newc > /out/ramdisk'
