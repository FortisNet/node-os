#!/bin/sh
# Build wg from the pinned tools archive. The orchestrator manages links
# and peers itself, so leave wg-quick, completions and service files out.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
mkdir /tmp/wireguard-tools
cd /tmp/wireguard-tools
tar -xf /inputs/source.tar --strip-components=1
make -C src -j"$BUILD_JOBS" CC=gcc
install -m 755 -s src/wg /output/wg
/output/wg --version
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
} > /output/wireguard-tools.provenance
cd /output
sha256sum wg wireguard-tools.provenance > SHA256SUMS
