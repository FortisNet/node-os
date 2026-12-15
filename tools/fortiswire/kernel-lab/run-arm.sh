#!/bin/sh
# Apple Silicon only. Hardware virtualization, never x86 translation.
set -eu
umask 077
test "$(uname -sm)" = "Darwin arm64"
test "$(docker info --format '{{.Architecture}}')" = aarch64
cd "$(dirname "$0")"
lab=$PWD
root=$(cd ../../.. && pwd)
python3 -B "$root/tools/fortiswire/vendor.py" >&2
vpn=$(cd "$root/../fortiswire/vpn" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
archive=$(python3 "$root/tools/fetch_sources.py" linux)
pin=fb173f3ea32e16c1c93c43035804ba6daf3adc59
if test -z "${FW_AEGIS_SOURCE:-}"; then
  git clone -q --depth 1 --branch 0.9.1 https://github.com/aegis-aead/libaegis.git "$out/aegis"
  FW_AEGIS_SOURCE="$out/aegis"
fi
git -C "$FW_AEGIS_SOURCE" archive "$pin" >"$out/src.tar"
python3 prepare.py "$FW_AEGIS_SOURCE" "$out/gen"
swiftc guest.swift -o "$out/native"
codesign --sign - --entitlements guest.entitlements "$out/native"
docker build -t fw-lab-cross:local - <"$root/image/kernel/Dockerfile" >&2
docker build -t fortiswire-compare:local - <"$vpn/bench/Dockerfile.compare" >&2
docker run --rm --network none -e SANITIZE="${SANITIZE:-0}" -v "$archive:/src.tar.xz:ro" \
  -v "$lab:/lab:ro" -v "$root/image/kernel/fortiswire:/driver:ro" -v "$out:/out" fw-lab-cross:local sh /lab/arm-kernel.sh >&2
sh arm-peer.sh "$vpn" "$out" >&2
sh arm-disk.sh "$out" >&2
shasum -a 256 "$out/Image" "$out/arm.config" "$out/compare" "$out/fortiswire" >&2
if test "${SANITIZE:-0}" = 1; then
  sh arm-check.sh "$out"
else
  sh arm-matrix.sh "$out"
fi
