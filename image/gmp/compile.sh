#!/bin/sh
# Build the pinned upstream gmp shared library.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
# GMP 6.3.0's configure probes still use pre-C23 function syntax.
CFLAGS="$CFLAGS -std=gnu17" ./configure --prefix=/usr --disable-static
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install
/support/stage-runtime-library gmp
