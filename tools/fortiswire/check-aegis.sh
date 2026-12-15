#!/bin/sh
# Linux userspace test only. No gateway launch, host TUN, or image modification.
set -eu
cd "$(dirname "$0")/../.."
case "${1:-arm64}" in arm64|amd64) arch=${1:-arm64} ;; *) exit 2 ;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
prepare="$PWD/../fortiswire/vpn/tests/prepare-aegis.sh"
(cd "$tmp"; sh "$prepare" source-only)
tag=$(docker build --platform "linux/$arch" -q - <<'BUILD'
FROM alpine:3.23
RUN apk add --no-cache build-base linux-headers cmake openssl-dev openssl
BUILD
)
docker run --rm --platform "linux/$arch" --network none --cap-drop ALL \
  -v "$tmp/src:/src:ro" -v "$PWD/../fortiswire/vpn/include:/vpn/include:ro" \
  -v "$PWD/../fortiswire/vpn/fortiswire/include:/vpn/fortiswire/include:ro" \
  -v "$PWD/../fortiswire/vpn/tests:/vpn/tests:ro" "$tag" sh -ec '
cd /tmp
openssl version
cmake -S /src -B lib -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
cmake --build lib -j4
sh /vpn/tests/credentials.sh
for mode in compatible strict; do
  set --
  if test "$mode" = strict; then set -- -DFW_REQUIRE_AEGIS; fi
  c++ -O2 -std=c++20 -I/vpn/include -DFW_AEGIS_LOOPBACK "$@" -I/src/src/include \
    /vpn/tests/aegis.cpp lib/libaegis.a -lssl -lcrypto -o test-aegis
  ./test-aegis
done
'
