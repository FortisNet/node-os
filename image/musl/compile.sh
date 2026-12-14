#!/bin/sh
# Build the runtime loader and libc with the established musl ABI.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
target_arch=$(uname -m)
case "$target_arch" in x86_64|aarch64) ;; *) exit 2 ;; esac
mkdir /tmp/musl
tar -xf /inputs/source.tar -C /tmp/musl --strip-components=1
cd /tmp/musl
while IFS= read -r patch_name; do
  patch -p1 --batch --forward < "/recipe/patches/$patch_name"
done < /recipe/patches/series

LDFLAGS="-Wl,-soname,libc.musl-$target_arch.so.1 -Wl,-z,relro,-z,now" \
  ./configure --prefix=/usr --syslibdir=/lib
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install

loader=ld-musl-$target_arch.so.1
mkdir -p /tmp/stage/lib
mv /tmp/stage/usr/lib/libc.so "/tmp/stage/lib/$loader"
ln -s "$loader" "/tmp/stage/lib/libc.musl-$target_arch.so.1"
ln -s "../../lib/$loader" /tmp/stage/usr/lib/libc.so
printf 'int main(void) { return 0; }\n' > /tmp/musl-check.c
gcc /tmp/musl-check.c -o /tmp/musl-check
"/tmp/stage/lib/$loader" --library-path /tmp/stage/lib /tmp/musl-check
readelf -d "/tmp/stage/lib/$loader" | grep -F "Library soname: [libc.musl-$target_arch.so.1]"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/musl.tar .
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
  cd /recipe/patches
  sha256sum series
  while IFS= read -r patch_name; do sha256sum "$patch_name"; done < series
} > /output/musl.provenance
cd /output
sha256sum musl.tar musl.provenance > SHA256SUMS
