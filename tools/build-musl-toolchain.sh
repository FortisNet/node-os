#!/bin/sh
# Stage checked upstream inputs before bootstrapping the musl C/C++ toolchain.
set -eu

[ "$#" -eq 1 ] || [ "$#" -eq 2 ] || { echo "Usage: $0 amd64|arm64 [--release]" >&2; exit 2; }
case "$1" in amd64|arm64) ;; *) exit 2 ;; esac
case "${2:-}" in
  '') gcc_source=gcc; gcc_version=15.1.0 ;;
  --release) gcc_source=gcc-release; gcc_version=15.2.0 ;;
  *) exit 2 ;;
esac
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

archive=$(python3 "$here/fetch_sources.py" musl-cross-make)
ln "$archive" "$stage/musl-cross-make.tar.gz" 2>/dev/null || cp "$archive" "$stage/musl-cross-make.tar.gz"
for source in binutils "$gcc_source" linux musl; do
  archive=$(python3 "$here/fetch_sources.py" "$source")
  ln "$archive" "$stage/${archive##*/}" 2>/dev/null || cp "$archive" "$stage/${archive##*/}"
done
archive=$(python3 "$here/fetch_sources.py" fortify-headers)
ln "$archive" "$stage/fortify-headers.tar.gz" 2>/dev/null || cp "$archive" "$stage/fortify-headers.tar.gz"
docker build --platform "linux/$1" --build-arg "GCC_VERSION=$gcc_version" --build-arg "BUILD_JOBS=${FORTIS_SOURCE_JOBS:-4}" \
  --iidfile "$stage/image.id" -f "$here/Dockerfile.musl" "$stage" >&2
cat "$stage/image.id"
