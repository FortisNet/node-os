#!/bin/sh
# Standalone build. Does not edit release kernel, package inputs or boot flags.
set -eu
umask 077
cd "$(dirname "$0")"
lab=$PWD
root=$(cd ../../.. && pwd)
vpn=$(cd "$root/../node/vpn" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
archive=$(python3 "$root/tools/fetch_sources.py" linux)
kernel="$root/image/kernel"
pin=fb173f3ea32e16c1c93c43035804ba6daf3adc59
if test -z "${FW_AEGIS_SOURCE:-}"; then
  git clone --quiet --depth 1 --branch 0.9.1 https://github.com/aegis-aead/libaegis.git "$out/aegis"
  FW_AEGIS_SOURCE="$out/aegis"
fi
git -C "$FW_AEGIS_SOURCE" archive "$pin" >"$out/src.tar"
python3 prepare.py "$FW_AEGIS_SOURCE" "$out/gen"
docker build -t fw-lab-cross:local - <"$kernel/Dockerfile"
docker build -t fw-lab-qemu:local - <"$kernel/Dockerfile.boot"
docker build --platform linux/amd64 -t fw-lab-userspace:amd64 - <"$vpn/bench/Dockerfile.compare"
sh build-peer.sh "$vpn" "$out"
docker run --rm --network none -v "$archive:/src.tar.xz:ro" -v "$kernel:/config:ro" \
  -v "$lab:/lab:ro" -v "$out:/out" -e ARCH=x86 -e CROSS_COMPILE=x86_64-linux-gnu- \
  fw-lab-cross:local sh -ec '
  mkdir /linux; cd /linux
  tar xf /src.tar.xz --strip-components=1
  cp /config/config.x86_64 .config
  mkdir drivers/net/fwlab
  cp /lab/Makefile /lab/driver.c /lab/crypto.[ch] /out/gen/upstream.h drivers/net/fwlab/
  echo "obj-y += fwlab/" >> drivers/net/Makefile
  make CC=/config/compile-x86.sh olddefconfig
  cmp .config /config/config.x86_64
  make -s CC=/config/compile-x86.sh -j6 bzImage
  cp arch/x86/boot/bzImage /out/'
for first in disabled no-aes tun kernel kernel tun; do
  sh boot.sh "$vpn" "$out" "$first"
done
