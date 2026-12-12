#!/bin/sh
# Build the NVMe recovery commands and libraries without distro packages.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728 CC=gcc
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/cli /tmp/lib /tmp/stage
for component in json-c openssl; do
  (cd "/runtime/$component" && sha256sum -c SHA256SUMS)
  tar -xf "/runtime/$component/$component.tar" -C /tmp/stage
done
tar -xf /inputs/libnvme.tar.gz -C /tmp/lib --strip-components=1
tar -xf /inputs/source.tar -C /tmp/cli --strip-components=1
export PKG_CONFIG_LIBDIR=/tmp/stage/usr/lib/pkgconfig
export PKG_CONFIG_SYSROOT_DIR=/tmp/stage
meson setup /tmp/lib-build /tmp/lib --prefix=/usr --libdir=lib --wrap-mode=nodownload \
  -Dversion-tag=v1.16.2 -Ddocs=false -Dtests=false -Dexamples=false -Dpython=disabled \
  -Dopenssl=enabled -Djson-c=enabled -Dkeyutils=disabled -Dlibdbus=disabled -Dliburing=disabled
meson compile -C /tmp/lib-build -j "$BUILD_JOBS"
DESTDIR=/tmp/stage meson install -C /tmp/lib-build
meson setup /tmp/cli-build /tmp/cli --prefix=/usr --libdir=lib --wrap-mode=nodownload \
  -Dversion-tag=v2.16 -Ddocs=false -Djson-c=enabled -Dnvme-tests=false
meson compile -C /tmp/cli-build -j "$BUILD_JOBS"
DESTDIR=/tmp/stage meson install -C /tmp/cli-build
LD_LIBRARY_PATH=/tmp/stage/usr/lib /tmp/stage/usr/sbin/nvme version
(cd /inputs && sha256sum libnvme.tar.gz) > /tmp/recipe-provenance
for component in json-c openssl; do
  grep -F 'source_sha256=' "/runtime/$component/$component.provenance" >> /tmp/recipe-provenance
done
/support/stage-runtime-library nvme-cli usr
