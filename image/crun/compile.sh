#!/bin/sh
# Build the OCI executable from its signed release source in a clean tree.
# Stage only the CLI and record the source and toolchain used.
set -eu

export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/crun
tar --zstd -xf /inputs/source.tar -C /tmp/crun --strip-components=1
cd /tmp/crun
# OpenRC uses the cgroup filesystem directly. The orchestrator runs the CLI
# and needs capabilities, OCI seccomp filters and cgroup-v2 device controls.
./configure --prefix=/usr --enable-crun --disable-libcrun --disable-shared \
  --enable-static --enable-caps --enable-seccomp --enable-bpf \
  --disable-systemd --disable-criu --enable-embedded-blake3
make -j"$BUILD_JOBS"
install -m 755 -s crun /output/crun
# The CLI re-executes through a sealed memfd, which some emulated
# builders cannot run. Check compile-time features here and exercise the
# actual binary in the appropriate guest.
for feature in CAP SECCOMP EBPF; do
  grep -Fxq "#define HAVE_$feature 1" config.h
done
readelf -h /output/crun | grep -E 'Advanced Micro Devices X86-64|AArch64'
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
} > /output/crun.provenance
cd /output
sha256sum crun crun.provenance > SHA256SUMS
