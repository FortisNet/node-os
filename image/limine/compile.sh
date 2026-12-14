#!/bin/sh
# Stage Limine's BIOS and x86_64 UEFI files and its native disk installer.
# Never write to a disk image.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728 CC=gcc
mkdir /tmp/limine
cd /tmp/limine
tar -xf /inputs/source.tar --strip-components=1
# The QCOW2 release uses disk boot in both firmware modes. It has no PXE or
# bootable CD image and the other release artifacts are containers.
./configure --prefix=/usr --enable-bios --enable-uefi-x86-64 \
  TOOLCHAIN_FOR_TARGET=llvm- CC_FOR_TARGET=clang LD_FOR_TARGET=ld.lld
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install
/tmp/stage/usr/bin/limine --version
test -s /tmp/stage/usr/share/limine/limine-bios.sys
test -s /tmp/stage/usr/share/limine/BOOTX64.EFI
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/limine.tar .
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
} > /output/limine.provenance
cd /output
sha256sum limine.tar limine.provenance > SHA256SUMS
