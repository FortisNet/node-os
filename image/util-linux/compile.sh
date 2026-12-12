#!/bin/sh
# Build the GPT and mount tools used by Fortis boot and recovery.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
patch -p1 --batch < /recipe/0001-libmount-include-fileutils.patch
CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
LDFLAGS="-Wl,-z,relro,-z,now" \
./configure --prefix=/usr --libdir=/usr/lib --disable-all-programs --disable-nls \
  --enable-libuuid --enable-libblkid --enable-libmount --enable-libsmartcols --enable-libfdisk \
  --enable-fdisks=check --enable-mount --enable-partx \
  --without-systemd --without-udev --without-cap-ng --without-econf --without-python \
  --without-ncursesw --without-readline
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install
# Keep the installed mount command unprivileged. Fortis init mounts as root.
chmod 0755 /tmp/stage/bin/mount
for tool in /tmp/stage/bin/mount /tmp/stage/usr/sbin/partx /tmp/stage/sbin/sfdisk; do
  LD_LIBRARY_PATH=/tmp/stage/usr/lib "$tool" --version
done
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/util-linux.tar bin sbin usr
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
  printf 'patch_sha256=%s\n' "$(sha256sum /recipe/0001-libmount-include-fileutils.patch | cut -d ' ' -f 1)"
} > /output/util-linux.provenance
cd /output
sha256sum util-linux.tar util-linux.provenance > SHA256SUMS
