#!/bin/sh
# Compile the Netfilter libraries before building nft. Stage files for
# packaging without writing anything outside the build container or output.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
for library in libmnl libnftnl; do
  mkdir "/tmp/$library"
  cd "/tmp/$library"
  case "$library" in libmnl) archive=libmnl.tar.bz2 ;; libnftnl) archive=libnftnl.tar.xz ;; esac
  tar -xf "/inputs/$archive" --strip-components=1
  ./configure --prefix=/usr --disable-static
  make -j"$BUILD_JOBS"
  # Install into the throwaway container so later configure and link steps
  # resolve the newly built libraries through pkg-config and the loader.
  make install
  make DESTDIR=/tmp/stage install
done
mkdir /tmp/nftables
cd /tmp/nftables
tar -xf /inputs/source.tar --strip-components=1
# Preserve the Alpine CLI, JSON support and full GMP arithmetic.
CONFIG_SHELL=/bin/bash bash ./configure --prefix=/usr --disable-static --disable-man-doc --enable-json --with-cli=readline
# nft embeds MAKE_STAMP in the compiled library. Fix its value before
# compilation and keep it when installing, where make may relink.
make -j"$BUILD_JOBS" MAKE_STAMP="$SOURCE_DATE_EPOCH"
make DESTDIR=/tmp/stage MAKE_STAMP="$SOURCE_DATE_EPOCH" install
LD_LIBRARY_PATH=/tmp/stage/usr/lib /tmp/stage/usr/sbin/nft --version
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/netfilter.tar .
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  cd /inputs
  sha256sum source.tar libmnl.tar.bz2 libnftnl.tar.xz
} > /output/netfilter.provenance
cd /output
sha256sum netfilter.tar netfilter.provenance > SHA256SUMS
