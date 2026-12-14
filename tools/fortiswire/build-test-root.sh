#!/bin/sh
# Use a trusted local package root from the Node OS build.
set -eu
test "$#" = 2 || { echo 'usage: build-test-root.sh ARCH.container-root.tar LOCAL_TAG' >&2; exit 2; }
case "$(basename "$1")" in
  aarch64.container-root.tar) platform=linux/arm64 ;;
  x86_64.container-root.tar) platform=linux/amd64 ;;
  *) exit 2 ;;
esac
test -s "$1"
archive=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
docker run --rm --network none -v "$archive:/rootfs.tar:ro" -v "$PWD/image:/src:ro" \
  "${BUILDER:-fortis-kernel-toolchain-qualification:20261202}" sh -ec '
  mkdir /rootfs
  cd /rootfs
  tar xf /rootfs.tar
  sh /src/prepare-fortis-layout.sh /rootfs
  sh /src/link-busybox-applets.sh /rootfs
  test ! -e usr/bin/wg
  test -x usr/sbin/nft
  tar cf - .' >"$tmp/root.tar"
docker import --platform "$platform" "$tmp/root.tar" "$2"
