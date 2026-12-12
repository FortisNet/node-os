#!/bin/sh
# Build FAT recovery tools and check a filesystem round trip.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728 CC=gcc
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
./configure --prefix=/usr --sbindir=/sbin --disable-nls --enable-compat-symlinks
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install
truncate -s 32M /tmp/fat.img
/tmp/stage/sbin/mkfs.fat -n FORTIS-TEST /tmp/fat.img
/tmp/stage/sbin/fsck.fat -n /tmp/fat.img
/support/stage-runtime-library dosfstools sbin usr
