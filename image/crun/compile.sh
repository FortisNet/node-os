#!/bin/sh
# Build the OCI executable from its signed release source in a clean tree.
# Stage only the CLI and record the source and toolchain used.
set -eu

export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now -L/tmp/dependencies/usr/lib"
export CPPFLAGS="-I/tmp/dependencies/usr/include"
export PKG_CONFIG_LIBDIR=/tmp/dependencies/usr/lib/pkgconfig
export PKG_CONFIG_SYSROOT_DIR=/tmp/dependencies
mkdir /tmp/crun /tmp/dependencies /tmp/argp
for component in json-c libcap libseccomp; do
  (cd "/runtime/$component" && sha256sum -c SHA256SUMS)
  tar -xf "/runtime/$component/$component.tar" -C /tmp/dependencies
done
cd /tmp/argp
tar -xf /inputs/argp-standalone.tar.gz --strip-components=1
patch -p1 --batch --forward < /recipe/argp-gnu89-inline.patch
autoreconf -fi
./configure --prefix=/usr
make -j"$BUILD_JOBS"
install -m 644 argp.h /tmp/dependencies/usr/include/
install -m 644 libargp.a /tmp/dependencies/usr/lib/
tar --zstd -xf /inputs/source.tar -C /tmp/crun --strip-components=1
cd /tmp/crun
# The orchestrator runs the CLI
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
  printf 'argp_source_sha256=%s\n' "$(sha256sum /inputs/argp-standalone.tar.gz | cut -d ' ' -f 1)"
  for component in json-c libcap libseccomp; do
    printf '%s_build_sha256=%s\n' "$component" "$(sha256sum "/runtime/$component/SHA256SUMS" | cut -d ' ' -f 1)"
  done
} > /output/crun.provenance
cd /output
sha256sum crun crun.provenance > SHA256SUMS
