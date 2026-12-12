#!/bin/sh
# Build one candidate twice in fresh offline containers using the same image
# ID. Check its output manifests and write the matching checksums to stdout.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
[ "$#" -eq 3 ] || { echo "Usage: $0 COMPONENT linux/amd64|linux/arm64 NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
component=$1 platform=$2 output=$3
case "$platform" in linux/amd64|linux/arm64) ;; *) exit 2 ;; esac
case "$component" in
  ca-certificates-bundle) dockerfile=$here/kernel/Dockerfile.disk ;;
  busybox|chrony|crun|dhcpcd|doas|dosfstools|e2fsprogs|gmp|jansson|json-c|libcap|libeconf|libseccomp|musl|ncurses|nftables|nvme-cli|openssh|openssl|util-linux|wireguard-tools|zlib) toolchain=$("$here/../tools/build-musl-toolchain.sh" "${platform#linux/}") ;;
  limine)
    compiler=$("$here/../tools/build-musl-toolchain.sh" "${platform#linux/}")
    compiler_tag=fortis-source-toolchain:${compiler#sha256:}
    docker tag "$compiler" "$compiler_tag"
    toolchain=$(docker build --platform "$platform" -q --build-arg "TOOLCHAIN_IMAGE=$compiler_tag" - < "$here/limine/Dockerfile")
    ;;
  *) echo "Unknown component: $component" >&2; exit 2 ;;
esac
mkdir -p -- "$(dirname -- "$output")"
mkdir -- "$output"
[ -n "${toolchain:-}" ] || toolchain=$(docker build --platform "$platform" -q - < "$dockerfile")
case "$component" in
  busybox) dependencies=openssl ;;
  crun) dependencies="json-c libcap libseccomp" ;;
  chrony) dependencies="libcap libseccomp" ;;
  e2fsprogs) dependencies=util-linux ;;
  nftables) dependencies="gmp jansson ncurses" ;;
  openssh) dependencies="openssl zlib" ;;
  nvme-cli) dependencies="openssl json-c" ;;
  *) dependencies= ;;
esac
if [ -n "$dependencies" ]; then
  FORTIS_RUNTIME_ARTIFACTS=$(CDPATH='' cd -- "$output" && pwd)/dependencies
  export FORTIS_RUNTIME_ARTIFACTS
  for dependency in $dependencies; do
    "$here/build-source.sh" "$dependency" "$toolchain" "$FORTIS_RUNTIME_ARTIFACTS/$dependency"
  done
fi
check_sums() {
  if command -v sha256sum >/dev/null; then
    sha256sum -c SHA256SUMS
  else
    shasum -a 256 -c SHA256SUMS
  fi
}
for pass in first second; do
  "$here/build-source.sh" "$component" "$toolchain" "$output/$pass"
  (cd "$output/$pass" && check_sums)
done
cmp "$output/first/SHA256SUMS" "$output/second/SHA256SUMS"
cat "$output/first/SHA256SUMS"
