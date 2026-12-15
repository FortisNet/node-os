#!/bin/sh
set -eu
vpn=$(cd "$1" && pwd)
out=$(cd "$2" && pwd)
mkdir -p "$out/ca"
(cd "$out/ca" && sh "$vpn/tests/credentials.sh")
docker run --rm --network none -v "$vpn:/vpn:ro" -v "$out:/out" -w /vpn fortiswire-compare:local sh -ec '
  if ! test -f /out/lib/libaegis.a; then
    mkdir -p /out/src
    tar xf /out/src.tar -C /out/src
    cmake -S /out/src -B /out/lib -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    cmake --build /out/lib -j6
  fi
  flags="-static -O3 -std=c++20 -Wall -Wextra -Werror -pthread -Iinclude -Ibench -Itests -I/out/src/src/include -DFW_AEGIS_LOOPBACK -DFW_REQUIRE_AEGIS"
  g++ $flags -DFW_NATIVE_GUEST -DFW_KERNEL_GUEST_TEST bench/compare.cpp /out/lib/libaegis.a -lssl -lcrypto -o /out/compare
  g++ $flags -DFORTISWIRE_FIXED_PROFILES src/fortiswire.cpp /out/lib/libaegis.a -lssl -lcrypto -o /out/fortiswire
  mkdir -p /out/root; cd /out/root; mkdir -p bin dev proc sys tmp work lib
  cd /out/root
  cp /bin/busybox /sbin/ip /usr/bin/wg bin/
  ln -sf busybox bin/sh
  cp -L /lib/ld-musl-aarch64.so.1 /usr/lib/libelf.so.1 /usr/lib/libmnl.so.0 /usr/lib/libcap.so.2 /usr/lib/libz.so.1 /usr/lib/libzstd.so.1 lib/
  cp /out/compare /out/fortiswire /vpn/bench/kernel.sh work/
  cd work
  mv kernel.sh setup.sh
  cp /out/ca/ca.pem /out/ca/client.pem /out/ca/client.key /out/ca/server.pem /out/ca/server.key .
  for r in client server; do mkdir -p "$r"; cp ca.pem client.pem server.pem "$r.key" "$r/"; done'
