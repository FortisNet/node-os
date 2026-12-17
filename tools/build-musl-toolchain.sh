#!/bin/sh
# Stage checked upstream inputs before bootstrapping the musl C/C++ toolchain.
set -eu

usage() {
  echo "Usage: $0 amd64|arm64 [--release] | --fetch-release-sources" >&2
  exit 2
}
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then usage; fi
fetch_only=no
case "$1" in
  amd64|arm64) mode=${2:-} ;;
  --fetch-release-sources)
    [ "$#" -eq 1 ] || usage
    mode=--release
    fetch_only=yes
    ;;
  *) usage ;;
esac
case "$mode" in
  '') gcc_source=gcc; gcc_version=15.1.0 ;;
  --release) gcc_source=gcc-release; gcc_version=15.2.0 ;;
  *) usage ;;
esac
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

# Only CI requests precompiled hosts. A failed check must never trigger a
# fallback. A new qualification job and local builds bootstrap from source.
if [ "$fetch_only" = no ] && [ "${FORTIS_CI_COMPILERS:-0}" = 1 ]; then
  profile=source
  if [ "$mode" = --release ]; then profile=release; fi
  url=$(sed -n 's/^url=//p' "$here/compilers.conf")
  pin=$(sed -n 's/^sha256=//p' "$here/compilers.conf")
  for item in manifest.json manifest.json.sig "$profile-$1.tsv" "$profile-$1.tar.zst"; do
    curl --proto '=https' --connect-timeout 15 --max-time 300 -fsS --retry 3 "$url/$item" -o "$stage/$item"
  done
  python3 -B "$here/compiler_package.py" "$stage" --load "$profile" "$1" "$pin"
  exit 0
fi

archive=$(python3 "$here/fetch_sources.py" musl-cross-make)
ln "$archive" "$stage/musl-cross-make.tar.gz" 2>/dev/null || cp "$archive" "$stage/musl-cross-make.tar.gz"
for source in binutils "$gcc_source" linux musl; do
  archive=$(python3 "$here/fetch_sources.py" "$source")
  ln "$archive" "$stage/${archive##*/}" 2>/dev/null || cp "$archive" "$stage/${archive##*/}"
done
archive=$(python3 "$here/fetch_sources.py" fortify-headers)
ln "$archive" "$stage/fortify-headers.tar.gz" 2>/dev/null || cp "$archive" "$stage/fortify-headers.tar.gz"
if [ "$fetch_only" = yes ]; then exit 0; fi
bootstrap=bootstrap
if [ -z "$mode" ] && [ -n "${FORTIS_CI_HOST:-}" ]; then
  printf '%s\n' "$FORTIS_CI_HOST" | grep -Eq '^sha256:[0-9a-f]{64}$' || exit 2
  actual=$(docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}} {{index .Config.Labels "io.fortisnet.purpose"}}' "$FORTIS_CI_HOST")
  [ "$actual" = "$FORTIS_CI_HOST linux/$1 node-os-ci" ] || exit 2
  # A missing local base must never resolve through a public registry.
  bootstrap="localhost/fortis-ci:${FORTIS_CI_HOST#sha256:}"
  docker tag "$FORTIS_CI_HOST" "$bootstrap"
fi
docker build --build-arg "BOOTSTRAP=$bootstrap" --platform "linux/$1" --build-arg "GCC_VERSION=$gcc_version" --build-arg "BUILD_JOBS=${FORTIS_SOURCE_JOBS:-4}" \
  --iidfile "$stage/image.id" -f "$here/Dockerfile.musl" "$stage" >&2
cat "$stage/image.id"
