#!/bin/sh
# Build e2fsprogs and verify that its ext4 create and check tools agree.
# Stage the install tree without changing the mounted host or VM image.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
mkdir /tmp/e2fsprogs /tmp/dependencies
(cd /runtime/util-linux && sha256sum -c SHA256SUMS)
tar -xf /runtime/util-linux/util-linux.tar -C /tmp/dependencies
export CPPFLAGS="-I/tmp/dependencies/usr/include"
export LDFLAGS="-L/tmp/dependencies/usr/lib"
cd /tmp/e2fsprogs
tar -xf /inputs/source.tar --strip-components=1
# Keep the shared e2fs libraries and use util-linux for blkid, UUID and
# generic fsck. The image consumes the ext4 tools and preserves /etc.
./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
  --with-udev-rules-dir=no --enable-elf-shlibs --enable-symlink-install \
  --disable-fsck --disable-uuidd --disable-libuuid --disable-libblkid --disable-nls
make -j"$BUILD_JOBS" LIBBLKID=-lblkid LIBUUID=-luuid
make DESTDIR=/tmp/stage LIBBLKID=-lblkid LIBUUID=-luuid install install-libs
# Use the staged library versions for a disposable filesystem smoke test.
truncate -s 32M /tmp/check.ext4
LD_LIBRARY_PATH=/tmp/stage/usr/lib:/tmp/dependencies/usr/lib /tmp/stage/usr/sbin/mke2fs -q -t ext4 -F /tmp/check.ext4
LD_LIBRARY_PATH=/tmp/stage/usr/lib:/tmp/dependencies/usr/lib /tmp/stage/usr/sbin/e2fsck -fn /tmp/check.ext4
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/e2fsprogs.tar .
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
} > /output/e2fsprogs.provenance
cd /output
sha256sum e2fsprogs.tar e2fsprogs.provenance > SHA256SUMS
