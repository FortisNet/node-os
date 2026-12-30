#!/usr/bin/env sh
# Build the x86-64 FortisWire gateway package from checked out sources.
#
#   build-gateway-package.sh FORTISWIRE_CHECKOUT FORTISAUTH_CHECKOUT NODE_CHECKOUT NEW_OUTPUT
#
# It also builds the registration agent of the node repository, with the
# identity library of this one.
#
# This follows the FortisWire "Static Linux gateway" workflow. The result is
# unsigned: only "Sign FortisWire gateway" signs a package for images.
set -eu
[ "$#" -eq 4 ] || { sed -n '2,10p' "$0" >&2; exit 2; }
source=$(CDPATH='' cd -- "$1" && pwd)
auth=$(CDPATH='' cd -- "$2" && pwd)
node=$(CDPATH='' cd -- "$3" && pwd)
node_os=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
mkdir -- "$4"
output=$(CDPATH='' cd -- "$4" && pwd)
jobs=$(nproc)
cd "$source"
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
sh scripts/fetch-openssl.sh
aegis=$(sh scripts/fetch-aegis.sh)
mkdir -p build/aegis build/openssl
tar -xzf "$aegis" -C build/aegis --strip-components=1
tar -xzf .deps/openssl-*.tar.gz -C build/openssl --strip-components=1
(cd build/openssl && ./Configure no-shared no-module no-dso no-tests no-apps no-docs && make -s "-j$jobs" build_libs)
cmake -S "$auth/device" -B build/device -DCMAKE_BUILD_TYPE=Release
cmake --build build/device "-j$jobs"
ctest --test-dir build/device --output-on-failure
make -C vpn "-j$jobs" FORTISAUTH_DIR="$auth" FORTISAUTH_DEVICE_LIB="$source/build/device/libfortisauth_device.a" \
  AEGIS_DIR="$source/build/aegis" CPPFLAGS="-I$source/build/openssl/include" \
  LDLIBS="-static -L$source/build/openssl -lssl -lcrypto" fortiswired fortis-link
for binary in fortiswired fortis-link; do
  strip -o "$output/$binary" "vpn/build/$binary"
  "$output/$binary" --cipher-info
done
cp build/openssl/LICENSE.txt "$output/OpenSSL-LICENSE.txt"
cp build/aegis/LICENSE "$output/libaegis-LICENSE.txt"
cp "$auth/third_party/crypto/sqisign/LICENSE" "$output/SQIsign-LICENSE.txt"
cp "$auth/third_party/crypto/sqisign/NOTICE" "$output/SQIsign-NOTICE.txt"
cp "$auth/LICENSE" "$output/FortisAuth-LICENSE.txt"
git -C "$auth" rev-parse HEAD > "$output/FORTISAUTH_REVISION"
git rev-parse HEAD > "$output/REVISION"
registration=$(mktemp -d)
make -C "$node/service-registration" "-j$jobs" package NODE_OS="$node_os" OUT="$registration/package"
make -C "$node/service-registration" "-j$jobs" test NODE_OS="$node_os" BUILD="$registration/package/build"
cp "$registration/package/fortis-register" "$output/fortis-register"
rm -r "$registration"
git -C "$node" rev-parse HEAD > "$output/NODE_REVISION"
git -C "$node_os" rev-parse HEAD > "$output/NODE_OS_REVISION"
cd "$output"
sha256sum fortiswired fortis-link fortis-register ./*REVISION ./*LICENSE.txt ./*NOTICE.txt | sed 's#  \./#  #' > SHA256SUMS
