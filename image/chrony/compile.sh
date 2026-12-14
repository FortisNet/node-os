#!/bin/sh
# Build the time service against the source-built libcap and libseccomp.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728 CC=gcc
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/source /tmp/stage /tmp/dependencies
for component in libcap libseccomp; do
  (cd "/runtime/$component" && sha256sum -c SHA256SUMS)
  tar -xf "/runtime/$component/$component.tar" -C /tmp/dependencies
done
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
for patch_name in max_resolve_interval.patch seccomp-musl.patch; do
  patch -p1 --batch < "/recipe/patches/$patch_name"
done
export CPPFLAGS="-I/tmp/dependencies/usr/include"
export LDFLAGS="$LDFLAGS -L/tmp/dependencies/usr/lib"
export LD_LIBRARY_PATH=/tmp/dependencies/usr/lib
./configure --prefix=/usr --sysconfdir=/etc/chrony --chronyrundir=/run/chrony \
  --disable-readline --enable-scfilter --disable-nts --disable-sechash --with-ntp-era=0 --with-user=chrony
make -j"$BUILD_JOBS"
install -Dm755 chronyd /tmp/stage/usr/sbin/chronyd
install -Dm755 chronyc /tmp/stage/usr/bin/chronyc
install -Dm644 /recipe/chrony.conf /tmp/stage/etc/chrony/chrony.conf
install -Dm644 /recipe/chrony.logrotate /tmp/stage/etc/logrotate.d/chrony
/tmp/stage/usr/sbin/chronyd -v | grep -F '+SCFILTER'
(cd /recipe/patches && sha256sum ./*.patch) > /tmp/recipe-provenance
/support/stage-runtime-library chrony etc usr
