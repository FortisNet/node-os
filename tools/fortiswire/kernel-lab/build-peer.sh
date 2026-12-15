#!/bin/sh
# Disposable lab only. No signing or deployment.
set -eu
cd "$(dirname "$0")"
test "$#" = 2 || exit 2
vpn=$(cd "$1" && pwd)
out=$(cd "$2" && pwd)
docker run --rm --platform linux/amd64 --network none --cap-drop ALL \
 -v "$vpn:/vpn:ro" -v "$out:/artifacts" fw-lab-userspace:amd64 sh -ec '
  cd /tmp
  mkdir src
  tar xf /artifacts/src.tar -C src
  cmake -S src -B lib -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
  cmake --build lib -j4
  g++ -static -std=c++20 -O2 -Wall -Wextra -Werror -pthread -I/vpn/include \
    -Isrc/src/include -DFW_AEGIS_LOOPBACK -DFW_REQUIRE_AEGIS -DFW_KERNEL_GUEST_TEST -DFW_KERNEL_GATEWAY \
    /vpn/src/fortiswired.cpp lib/libaegis.a -lssl -lcrypto -o /artifacts/guest-init'
