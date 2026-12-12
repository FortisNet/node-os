#!/bin/sh
# Build the pinned upstream libeconf shared library.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
cmake -S . -B /tmp/build -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_TESTS=OFF -DBUILD_EXAMPLES=OFF
cmake --build /tmp/build --parallel "$BUILD_JOBS"
DESTDIR=/tmp/stage cmake --install /tmp/build
/support/stage-runtime-library libeconf
