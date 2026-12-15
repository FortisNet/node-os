#!/bin/sh
# Read the pinned Linux archive and x86_64 configuration. Build a kernel and
# its provenance in an offline container and write them to a new directory.
# Never install a package or change the source or configuration during a build.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
[ "$#" -eq 2 ] || { echo "Usage: $0 TOOLCHAIN_IMAGE_ID NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
toolchain=$1
case "$toolchain" in
  sha256:*) hash=${toolchain#sha256:} ;;
  *) hash= ;;
esac
case "$hash" in
  ""|*[!0-9a-f]*) echo "Expected a sha256 Docker toolchain image ID" >&2; exit 2 ;;
esac
[ "${#hash}" -eq 64 ] || { echo "Expected a sha256 Docker toolchain image ID" >&2; exit 2; }
python3 -B "$root/tools/fortiswire/vendor.py" >&2
docker image inspect "$toolchain" >/dev/null
python3 "$root/tools/kernel_config.py" "$here/config.x86_64" >&2
archive=$(python3 "$root/tools/fetch_sources.py" linux)
output=$2
mkdir -p -- "$(dirname -- "$output")"
output_parent=$(CDPATH='' cd -- "$(dirname -- "$output")" && pwd)
output=$output_parent/$(basename -- "$output")
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "Kernel output already exists: $output" >&2
  exit 2
fi
stage=$(mktemp -d "$output_parent/.kernel.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

docker run --rm --init --network none \
  -v "$archive:/kernel.tar.xz:ro" \
  -v "$here/fortiswire:/fortiswire:ro" \
  -v "$here/config.x86_64:/kernel.config:ro" \
  -v "$here/compile-x86.sh:/kernel-cc:ro" \
  -v "$stage:/artifacts" \
  -e "BUILD_JOBS=${FORTIS_KERNEL_JOBS:-8}" \
  -e "TOOLCHAIN_ID=$toolchain" \
  "$toolchain" sh -euc '
    export LC_ALL=C TZ=UTC
    export SOURCE_DATE_EPOCH=1796039728 KBUILD_BUILD_TIMESTAMP="Mon Nov 30 11:55:28 UTC 2026"
    export KBUILD_BUILD_USER=fortis KBUILD_BUILD_HOST=builder KBUILD_BUILD_VERSION=1
    export ARCH=x86 CROSS_COMPILE=x86_64-linux-gnu-
    set -- CC=/kernel-cc
    export KCFLAGS="-fdebug-prefix-map=/tmp/linux=/usr/src/linux"
    export KAFLAGS="$KCFLAGS"
    mkdir /tmp/linux
    tar -xf /kernel.tar.xz -C /tmp/linux --strip-components=1
    cd /tmp/linux
    mkdir drivers/net/fortiswire
    cp /fortiswire/Makefile /fortiswire/crypto.c /fortiswire/crypto.h /fortiswire/driver.c /fortiswire/gateway.h /fortiswire/upstream.h drivers/net/fortiswire/
    echo "obj-y += fortiswire/" >> drivers/net/Makefile
    cp /kernel.config .config
    make "$@" olddefconfig
    if ! cmp -s /kernel.config .config; then
      scripts/diffconfig /kernel.config .config >&2
      echo "Committed kernel configuration changed in olddefconfig" >&2
      exit 1
    fi
    make "$@" -j"$BUILD_JOBS" bzImage
    grep -q " fortiswire_init$" System.map
    make "$@" -s kernelrelease > /artifacts/kernel.release
    cp arch/x86/boot/bzImage /artifacts/bzImage
    {
      printf "toolchain=%s\n" "$TOOLCHAIN_ID"
      printf "source_sha256=%s\n" "$(sha256sum /kernel.tar.xz | cut -d " " -f 1)"
      printf "config_sha256=%s\n" "$(sha256sum /kernel.config | cut -d " " -f 1)"
      printf "fortiswire_sha256=%s\n" "$(cd drivers/net/fortiswire && sha256sum Makefile crypto.c crypto.h driver.c gateway.h upstream.h | sha256sum | cut -d " " -f 1)"
    } > /artifacts/kernel.provenance
    cd /artifacts
    sha256sum bzImage kernel.release kernel.provenance > SHA256SUMS
  '
mv -- "$stage" "$output"
trap - EXIT
printf '%s\n' "$output"
