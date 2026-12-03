#!/bin/sh
# Read pinned sources and stage musl for the Alpine userspace ABI.
# Exercise the staged loader inside the build container.
set -eu

export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
target_arch=$(uname -m)
case "$target_arch" in x86_64|aarch64) ;; *) exit 2 ;; esac
cd /tmp
tar -xf /inputs/aports.tar.gz "aports-$APORTS_COMMIT/main/musl"
srcdir=/tmp/aports-$APORTS_COMMIT/main/musl
export BOOTSTRAP=
# The recipe specifies the compatibility and security patches in order.
source=
pkgver=
pkgrel=
# shellcheck source=/dev/null
. "$srcdir/APKBUILD"
: "${source:?missing recipe sources}" "${pkgver:?missing recipe version}" "${pkgrel:?missing recipe revision}"
mkdir /tmp/musl
tar -xf /inputs/source.tar -C /tmp/musl --strip-components=1
cd /tmp/musl
for entry in $source; do
  case "$entry" in
    *.patch) patch -p1 --batch --forward < "$srcdir/$entry" ;;
  esac
done
printf '%s\n' "$pkgver" > VERSION
# Keep the target's existing shared-object name and loader path so Alpine
# executables can run with this candidate. Let musl choose optimization flags.
LDFLAGS="-Wl,-soname,libc.musl-$target_arch.so.1 -Wl,-z,relro,-z,now" \
  ./configure --prefix=/usr --syslibdir=/lib
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install

loader=ld-musl-$target_arch.so.1
mkdir -p /tmp/stage/lib
mv /tmp/stage/usr/lib/libc.so "/tmp/stage/lib/$loader"
ln -s "$loader" "/tmp/stage/lib/libc.musl-$target_arch.so.1"
ln -s "../../lib/$loader" /tmp/stage/usr/lib/libc.so
"/tmp/stage/lib/$loader" --library-path /tmp/stage/lib /bin/busybox sh -ec 'test -r /etc/alpine-release'
readelf -d "/tmp/stage/lib/$loader" | grep -F "Library soname: [libc.musl-$target_arch.so.1]"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/musl.tar .
{
  printf 'toolchain=%s\naports_commit=%s\n' "$TOOLCHAIN_ID" "$APORTS_COMMIT"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
  printf 'aports_sha256=%s\n' "$(sha256sum /inputs/aports.tar.gz | cut -d ' ' -f 1)"
  printf 'version=%s-r%s\n' "$pkgver" "$pkgrel"
} > /output/musl.provenance
cd /output
sha256sum musl.tar musl.provenance > SHA256SUMS
