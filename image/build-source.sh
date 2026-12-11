#!/bin/sh
# Read pinned component and any compatibility recipe sources and build a candidate
# for one architecture using an offline build container. Never install the
# payload or create a signing key.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/.." && pwd)
[ "$#" -eq 3 ] || { echo "Usage: $0 busybox|crun|e2fsprogs|limine|musl|nftables|openssh|wireguard-tools TOOLCHAIN_IMAGE_ID NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
component=$1
case "$component" in busybox|crun|e2fsprogs|limine|musl|nftables|openssh|wireguard-tools) ;; *) echo "Unknown component: $component" >&2; exit 2 ;; esac
toolchain=$2
printf '%s\n' "$toolchain" | grep -Eq '^sha256:[0-9a-f]{64}$' ||
  { echo "Expected a full Docker toolchain image ID" >&2; exit 2; }
arch=$(docker image inspect --format '{{.Architecture}}' "$toolchain")
case "$arch" in amd64|arm64) ;; *) echo "Unsupported source build target: $arch" >&2; exit 2 ;; esac
source_archive=$(python3 "$root/tools/fetch_sources.py" "$component")

mkdir -p -- "$(dirname -- "$3")"
output=$(CDPATH='' cd -- "$(dirname -- "$3")" && pwd)/$(basename -- "$3")
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "Output already exists: $output" >&2
  exit 2
fi
stage=$(mktemp -d "$(dirname -- "$output")/.source.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

set --
case "$component" in
  busybox|musl|openssh)
    aports=$(python3 "$root/tools/fetch_sources.py" alpine-aports)
    set -- -v "$aports:/inputs/aports.tar.gz:ro" -e "APORTS_COMMIT=${aports##*/}"
    ;;
  nftables)
    libmnl=$(python3 "$root/tools/fetch_sources.py" libmnl)
    libnftnl=$(python3 "$root/tools/fetch_sources.py" libnftnl)
    set -- -v "$libmnl:/inputs/libmnl.tar.bz2:ro" -v "$libnftnl:/inputs/libnftnl.tar.xz:ro"
    ;;
esac
docker run --rm --init --network none --platform "linux/$arch" "$@" \
  -v "$source_archive:/inputs/source.tar:ro" \
  -v "$here/$component:/recipe:ro" -v "$stage:/output" \
  -e "TOOLCHAIN_ID=$toolchain" -e "BUILD_JOBS=${FORTIS_SOURCE_JOBS:-8}" \
  -e "FORTIS_BUSYBOX_PROFILE=${FORTIS_BUSYBOX_PROFILE:-default}" \
  "$toolchain" /recipe/compile.sh

mv -- "$stage" "$output"
trap - EXIT
printf '%s\n' "$output"
