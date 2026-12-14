#!/bin/sh
# Build the pinned upstream libseccomp shared library.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
./configure --prefix=/usr --disable-static --disable-python
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install
/support/stage-runtime-library libseccomp
