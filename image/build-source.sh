#!/bin/sh
# Read pinned component and any compatibility recipe sources and build a candidate
# for one architecture using an offline build container. Never install the
# payload or create a signing key.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/.." && pwd)
[ "$#" -eq 3 ] || { echo "Usage: $0 busybox|ca-certificates-bundle|chrony|crun|dhcpcd|doas|dosfstools|e2fsprogs|gmp|jansson|json-c|libcap|libeconf|libseccomp|limine|musl|ncurses|nftables|nvme-cli|openssh|openssl|util-linux|zlib TOOLCHAIN_IMAGE_ID NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
component=$1
case "$component" in busybox|ca-certificates-bundle|chrony|crun|dhcpcd|doas|dosfstools|e2fsprogs|gmp|jansson|json-c|libcap|libeconf|libseccomp|limine|musl|ncurses|nftables|nvme-cli|openssh|openssl|util-linux|zlib) ;; *) echo "Unknown component: $component" >&2; exit 2 ;; esac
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
  busybox|chrony|crun|e2fsprogs|openssh)
    case "$component" in
      busybox) source_dependencies="skalibs utmps" ;;
      crun) source_dependencies=argp-standalone ;;
      *) source_dependencies= ;;
    esac
    for dependency in $source_dependencies; do
      archive=$(python3 "$root/tools/fetch_sources.py" "$dependency")
      set -- "$@" -v "$archive:/inputs/$dependency.tar.gz:ro"
    done
    dependencies=$(CDPATH='' cd -- "${FORTIS_RUNTIME_ARTIFACTS:?set FORTIS_RUNTIME_ARTIFACTS to the library builds}" && pwd)
    case "$component" in
      busybox)
        inputs=openssl
        set -- "$@" -v "$root/tests/busybox_redirect_check.py:/tests/redirect.py:ro"
        ;;
      crun) inputs="json-c libcap libseccomp" ;;
      chrony) inputs="libcap libseccomp" ;;
      e2fsprogs) inputs=util-linux ;;
      openssh) inputs="openssl zlib" ;;
    esac
    for dependency in $inputs; do
      [ -d "$dependencies/$dependency" ] || { echo "Missing library build: $dependency" >&2; exit 2; }
      set -- "$@" -v "$dependencies/$dependency:/runtime/$dependency:ro"
    done
    ;;
  ncurses)
    readline=$(python3 "$root/tools/fetch_sources.py" readline)
    set -- -v "$readline:/inputs/readline.tar.gz:ro"
    for patch_number in 001 002 003; do
      archive=$(python3 "$root/tools/fetch_sources.py" "readline-patch-$patch_number")
      set -- "$@" -v "$archive:/inputs/readline83-$patch_number:ro"
    done
    ;;
  nvme-cli)
    libnvme=$(python3 "$root/tools/fetch_sources.py" libnvme)
    dependencies=$(CDPATH='' cd -- "${FORTIS_RUNTIME_ARTIFACTS:?set FORTIS_RUNTIME_ARTIFACTS to the library builds}" && pwd)
    set -- -v "$libnvme:/inputs/libnvme.tar.gz:ro"
    for dependency in openssl json-c; do
      [ -d "$dependencies/$dependency" ] || { echo "Missing library build: $dependency" >&2; exit 2; }
      set -- "$@" -v "$dependencies/$dependency:/runtime/$dependency:ro"
    done
    ;;
  nftables)
    libmnl=$(python3 "$root/tools/fetch_sources.py" libmnl)
    libnftnl=$(python3 "$root/tools/fetch_sources.py" libnftnl)
    set -- -v "$libmnl:/inputs/libmnl.tar.bz2:ro" -v "$libnftnl:/inputs/libnftnl.tar.xz:ro"
    dependencies=$(CDPATH='' cd -- "${FORTIS_RUNTIME_ARTIFACTS:?set FORTIS_RUNTIME_ARTIFACTS to the library builds}" && pwd)
    for dependency in gmp jansson ncurses; do
      [ -d "$dependencies/$dependency" ] || { echo "Missing library build: $dependency" >&2; exit 2; }
      set -- "$@" -v "$dependencies/$dependency:/runtime/$dependency:ro"
    done
    ;;
esac
docker run --rm --init --network none --platform "linux/$arch" "$@" \
  -v "$source_archive:/inputs/source.tar:ro" \
  -v "$here/$component:/recipe:ro" -v "$stage:/output" \
  -v "$here/stage-runtime-library.sh:/support/stage-runtime-library:ro" \
  -e "TOOLCHAIN_ID=$toolchain" -e "BUILD_JOBS=${FORTIS_SOURCE_JOBS:-8}" \
  -e "FORTIS_BUSYBOX_PROFILE=${FORTIS_BUSYBOX_PROFILE:-default}" \
  "$toolchain" /recipe/compile.sh

mv -- "$stage" "$output"
trap - EXIT
printf '%s\n' "$output"
