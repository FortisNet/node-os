#!/bin/sh
# Build the runtime shared library from the checked upstream archive.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
LDFLAGS="-Wl,-z,relro,-z,now" ./configure --prefix=/usr
make -j"$BUILD_JOBS"
make test
make DESTDIR=/tmp/stage install
libdir=/tmp/stage/usr/lib
test -L "$libdir/libz.so.1"
readelf -d "$libdir/libz.so.1" | grep -F 'Library soname: [libz.so.1]'
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/zlib.tar usr/include usr/lib
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
} > /output/zlib.provenance
cd /output
sha256sum zlib.tar zlib.provenance > SHA256SUMS
