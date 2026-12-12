#!/bin/sh
# Build ncurses, terminfo and Readline against the same musl toolchain.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/ncurses /tmp/readline /tmp/stage
tar -xf /inputs/source.tar -C /tmp/ncurses --strip-components=1
cd /tmp/ncurses
./configure --prefix=/usr --libdir=/usr/lib \
  --with-shared --without-normal --without-debug --without-ada --without-cxx \
  --without-tests --enable-widec \
  --with-default-terminfo-dir=/etc/terminfo \
  --with-terminfo-dirs=/etc/terminfo:/usr/share/terminfo
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install

tar -xf /inputs/readline.tar.gz -C /tmp/readline --strip-components=1
cd /tmp/readline
for number in 001 002 003; do patch -p0 --batch < "/inputs/readline83-$number"; done
patch -p0 --batch < /recipe/fix-ncurses-underlinking.patch
CPPFLAGS="-I/tmp/stage/usr/include/ncursesw" \
LDFLAGS="$LDFLAGS -L/tmp/stage/usr/lib" LD_LIBRARY_PATH=/tmp/stage/usr/lib \
  ./configure --prefix=/usr --with-curses --enable-multibyte
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install
test -e /tmp/stage/etc/terminfo/x/xterm
(cd /inputs && sha256sum readline.tar.gz readline83-001 readline83-002 readline83-003) > /tmp/recipe-provenance
/support/stage-runtime-library ncurses etc usr
