#!/bin/sh
# Build the pinned upstream libcap shared library.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
make -C libcap CC=gcc BUILD_CC=gcc cap_names.h
make -C libcap -j"$BUILD_JOBS" CC=gcc BUILD_CC=gcc SHARED=yes PTHREADS=yes libcap.so libpsx.so
make -C libcap CC=gcc BUILD_CC=gcc SHARED=yes PTHREADS=yes \
  DESTDIR=/tmp/stage prefix=/usr lib=lib install
/support/stage-runtime-library libcap
