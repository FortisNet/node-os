#!/bin/sh
# Build the cloud VM's DHCP client with the existing hook paths and privilege separation.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728 CC=gcc
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
for patch_name in busybox-logger.patch fix-daemonising.patch fix-chrony-conf-location.patch; do
  patch -p1 --batch < "/recipe/patches/$patch_name"
done
./configure --prefix=/usr --sbindir=/sbin --sysconfdir=/etc \
  --libexecdir=/usr/lib/dhcpcd --localstatedir=/var --dbdir=/var/lib/dhcpcd \
  --rundir=/run/dhcpcd --runstatedir=/run/dhcpcd --privsepuser=dhcpcd \
  --enable-ipv6 --enable-privsep --enable-seccomp --without-dev --without-udev
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install
/tmp/stage/sbin/dhcpcd --version
(cd /recipe/patches && sha256sum ./*.patch) > /tmp/recipe-provenance
/support/stage-runtime-library dhcpcd etc sbin usr
