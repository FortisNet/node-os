#!/bin/sh
# Build one candidate twice in fresh offline containers using the same image
# ID. Check its output manifests and write the matching checksums to stdout.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
[ "$#" -eq 3 ] || { echo "Usage: $0 COMPONENT linux/amd64|linux/arm64 NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
component=$1 platform=$2 output=$3
case "$platform" in linux/amd64|linux/arm64) ;; *) exit 2 ;; esac
case "$component" in
  busybox|musl) dockerfile=$here/Dockerfile.source ;;
  crun|e2fsprogs|limine|nftables|openssh|wireguard-tools) dockerfile=$here/$component/Dockerfile ;;
  *) echo "Unknown component: $component" >&2; exit 2 ;;
esac
mkdir -p -- "$(dirname -- "$output")"
mkdir -- "$output"
toolchain=$(docker build --platform "$platform" -q - < "$dockerfile")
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
