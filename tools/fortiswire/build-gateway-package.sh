#!/usr/bin/env sh
# Build the x86-64 FortisWire gateway package from checked out sources.
#
#   build-gateway-package.sh FORTISWIRE_CHECKOUT FORTISAUTH_CHECKOUT NEW_OUTPUT [london NODE_CHECKOUT]
#
# "london" builds for the two London hosts. They reserve eight dedicated
# channels instead of three, and move to the native gateway in place, so their
# package also has PID 1, the base firewall, the health receipt program, the
# registration agent of the node repository and native-layout.sh. An image
# build refuses these extra files.
#
# This follows the FortisWire "Static Linux gateway" workflow. The result is
# unsigned: only "Sign FortisWire gateway" signs a package for images.
set -eu
profile=${4:-standard}
flags=
case "$#:$profile" in
  3:standard | 4:standard) ;;
  5:london) flags=-DFW_LONDON_PIN_MIGRATION ;;
  *) sed -n '2,13p' "$0" >&2; exit 2 ;;
esac
tools=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
source=$(CDPATH='' cd -- "$1" && pwd)
auth=$(CDPATH='' cd -- "$2" && pwd)
mkdir -- "$3"
output=$(CDPATH='' cd -- "$3" && pwd)
if [ "$profile" = london ]; then node=$(CDPATH='' cd -- "$5" && pwd); fi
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
  AEGIS_DIR="$source/build/aegis" CPPFLAGS="-I$source/build/openssl/include $flags" \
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
extra=
if [ "$profile" = london ]; then
  extra='fortis-init fortis-receipt fortis-register nftables.nft layout NODE_OS_REVISION NODE_REVISION PROFILE'
  node_os=$(CDPATH='' cd -- "$tools/../.." && pwd)
  g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -static-pie -fPIE -fstack-protector-strong \
    -Wl,-z,relro,-z,now -s "$node_os/image/kernel/fortis-init.cpp" -o "$output/fortis-init"
  g++ -std=c++23 -Wall -Wextra -Werror -Os -static -s "$tools/discovery/receipt.cpp" -o "$output/fortis-receipt"
  "$output/fortis-receipt" --self-test
  # The agent uses the identity library of this repository.
  registration=$(mktemp -d)
  make -C "$node/service-registration" "-j$jobs" package NODE_OS="$node_os" OUT="$registration/package"
  make -C "$node/service-registration" "-j$jobs" test NODE_OS="$node_os" BUILD="$registration/package/build"
  cp "$registration/package/fortis-register" "$output/fortis-register"
  rm -r "$registration"
  git -C "$node" rev-parse HEAD > "$output/NODE_REVISION"
  cp "$node_os/image/files/nftables.nft" "$output/nftables.nft"
  cp "$tools/discovery/london/native-layout.sh" "$output/layout"
  git -C "$node_os" rev-parse HEAD > "$output/NODE_OS_REVISION"
  echo london > "$output/PROFILE"
fi
cd "$output"
# shellcheck disable=SC2086 # a list of file names
sha256sum fortiswired fortis-link REVISION FORTISAUTH_REVISION ./*LICENSE.txt ./*NOTICE.txt $extra | sed 's#  \./#  #' > SHA256SUMS
