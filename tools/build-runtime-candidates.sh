#!/bin/sh
# Build every source artifact needed by a standalone signed runtime candidate.
set -eu

[ "$#" -eq 2 ] || [ "$#" -eq 3 ] ||
  { echo "Usage: $0 amd64|arm64 NEW_OUTPUT_DIRECTORY [TOOLCHAIN_IMAGE_ID]" >&2; exit 2; }
case "$1" in
  amd64) architecture=x86_64 ;;
  arm64) architecture=aarch64 ;;
  *) exit 2 ;;
esac
platform=linux/$1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/.." && pwd)
toolchain=${3:-}
if [ -z "$toolchain" ]; then toolchain=$("$here/build-musl-toolchain.sh" "$1"); fi
printf '%s\n' "$toolchain" | grep -Eq '^sha256:[0-9a-f]{64}$' ||
  { echo "Expected a full Docker toolchain image ID" >&2; exit 2; }
[ "$(docker image inspect --format '{{.Architecture}}' "$toolchain")" = "$1" ] ||
  { echo "The toolchain architecture differs from $platform" >&2; exit 2; }

mkdir -- "$2"
output=$(CDPATH='' cd -- "$2" && pwd)
export FORTIS_RUNTIME_ARTIFACTS="$output"
export FORTIS_BUSYBOX_PROFILE=default

for component in ca-certificates-bundle gmp jansson json-c libcap libeconf   libseccomp musl util-linux zlib openssl doas ncurses busybox crun nftables wireguard-tools; do
  "$root/image/build-source.sh" "$component" "$toolchain" "$output/$component"
done
if [ "$architecture" = x86_64 ]; then
  for component in chrony dhcpcd dosfstools e2fsprogs nvme-cli openssh; do
    "$root/image/build-source.sh" "$component" "$toolchain" "$output/$component"
  done
  FORTIS_BUSYBOX_PROFILE=vm "$root/image/build-source.sh" busybox "$toolchain" "$output/busybox-vm"
  compiler_tag=fortis-source-toolchain:${toolchain#sha256:}
  docker tag "$toolchain" "$compiler_tag"
  limine_tools=$(docker build --platform "$platform" -q --build-arg "TOOLCHAIN_IMAGE=$compiler_tag" - < "$root/image/limine/Dockerfile")
  "$root/image/build-source.sh" limine "$limine_tools" "$output/limine"
fi
