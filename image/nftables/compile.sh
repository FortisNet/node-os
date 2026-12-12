#!/bin/sh
# Compile the Netfilter libraries before building nft. Stage files for
# packaging without writing anything outside the build container or output.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now -L/tmp/dependencies/usr/lib -Wl,-rpath-link,/tmp/dependencies/usr/lib"
export CPPFLAGS="-I/tmp/dependencies/usr/include -I/tmp/dependencies/usr/include/ncursesw"
export PKG_CONFIG_LIBDIR=/tmp/dependencies/usr/lib/pkgconfig
export PKG_CONFIG_SYSROOT_DIR=/tmp/dependencies
mkdir /tmp/dependencies
for component in gmp jansson ncurses; do
  (cd "/runtime/$component" && sha256sum -c SHA256SUMS)
  tar -xf "/runtime/$component/$component.tar" -C /tmp/dependencies
done
for library in libmnl libnftnl; do
  mkdir "/tmp/$library"
  cd "/tmp/$library"
  case "$library" in libmnl) archive=libmnl.tar.bz2 ;; libnftnl) archive=libnftnl.tar.xz ;; esac
  case "$library" in
    libmnl) bzip2 -dc "/inputs/$archive" | tar -xf - --strip-components=1 ;;
    libnftnl) tar -xf "/inputs/$archive" --strip-components=1 ;;
  esac
  ./configure --prefix=/usr --disable-static
  make -j"$BUILD_JOBS"
  # Keep target libraries separate from the compiler host's userspace.
  make DESTDIR=/tmp/dependencies install
  make DESTDIR=/tmp/stage install
done
find /tmp/dependencies/usr/lib -maxdepth 1 -name "*.la" -delete
mkdir /tmp/nftables
cd /tmp/nftables
tar -xf /inputs/source.tar --strip-components=1
# Keep Readline, JSON support and full GMP arithmetic.
CONFIG_SHELL=/bin/bash bash ./configure --prefix=/usr --disable-static --disable-man-doc --enable-json --with-cli=readline
# nft embeds MAKE_STAMP in the compiled library. Fix its value before
# compilation and keep it when installing, where make may relink.
make -j"$BUILD_JOBS" MAKE_STAMP="$SOURCE_DATE_EPOCH"
make DESTDIR=/tmp/stage MAKE_STAMP="$SOURCE_DATE_EPOCH" install
LD_LIBRARY_PATH=/tmp/stage/usr/lib:/tmp/dependencies/usr/lib /tmp/stage/usr/sbin/nft --version
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/netfilter.tar .
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  cd /inputs
  sha256sum source.tar libmnl.tar.bz2 libnftnl.tar.xz
} > /output/netfilter.provenance
cd /output
sha256sum netfilter.tar netfilter.provenance > SHA256SUMS
