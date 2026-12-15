#!/bin/sh
# Standalone build. Does not edit release kernel, package inputs or boot flags.
set -eu
umask 077
cd "$(dirname "$0")"
root=$(cd ../../.. && pwd)
python3 -B "$root/tools/fortiswire/vendor.py" >&2
vpn=$(cd "$root/../fortiswire/vpn" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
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
cmp "$out/gen/upstream.h" "$kernel/fortiswire/upstream.h"
toolchain=$(docker image inspect fw-lab-cross:local --format '{{.Id}}')
sh "$kernel/build-kernel.sh" "$toolchain" "$out/kernel"
python3 "$root/tools/ci_build.py" verify-kernel "$out/kernel"
cp "$out/kernel/bzImage" "$out/"
for first in disabled no-aes tun kernel kernel tun; do
  sh boot.sh "$vpn" "$out" "$first"
done
