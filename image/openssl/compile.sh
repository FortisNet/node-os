#!/bin/sh
# Build the OpenSSL 3 shared libraries required by the userspace.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
case "$(uname -m)" in
  x86_64) target=linux-x86_64 ;;
  aarch64) target=linux-aarch64 ;;
  *) exit 2 ;;
esac
mkdir /tmp/source /tmp/build
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
patch --batch --fuzz=0 -d /tmp/source -p1 < /recipe/CVE-2026-120664.patch
cd /tmp/build
CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
LDFLAGS="-Wl,-z,relro,-z,now" \
perl /tmp/source/Configure "$target" --prefix=/usr --libdir=lib --openssldir=/etc/ssl \
  shared no-apps no-docs no-tests
make -j"$BUILD_JOBS" build_sw
make DESTDIR=/tmp/stage install_dev install_engines install_modules install_ssldirs
for name in libssl libcrypto; do
  readelf -d "/tmp/stage/usr/lib/$name.so.3" | grep -F "Library soname: [$name.so.3]"
done
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/openssl.tar etc/ssl usr/include usr/lib
{
  printf 'patch_sha256=%s\n' "$(sha256sum /recipe/CVE-2026-120664.patch | cut -d ' ' -f 1)"
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
} > /output/openssl.provenance
cd /output
sha256sum openssl.tar openssl.provenance > SHA256SUMS
