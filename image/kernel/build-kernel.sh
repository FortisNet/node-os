#!/bin/sh
# Read the pinned Linux archive and x86_64 configuration. Build a kernel and
# matching modules in an offline container and write them to a new directory.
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
docker image inspect "$toolchain" >/dev/null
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
    # scripts/Makefile.btf uses JOBS for pahole independently of make -j.
    # Parallel BTF encoding in pahole 1.25 can assign different type IDs.
    set -- CC=/kernel-cc JOBS=1
    export KCFLAGS="-fdebug-prefix-map=/tmp/linux=/usr/src/linux"
    export KAFLAGS="$KCFLAGS"
    mkdir /tmp/linux /tmp/modules
    tar -xf /kernel.tar.xz -C /tmp/linux --strip-components=1
    cd /tmp/linux
    cp /kernel.config .config
    make "$@" olddefconfig
    if ! cmp -s /kernel.config .config; then
      scripts/diffconfig /kernel.config .config >&2
      echo "Committed kernel configuration changed in olddefconfig" >&2
      exit 1
    fi
    make "$@" -j"$BUILD_JOBS" bzImage modules
    make "$@" -s kernelrelease > /artifacts/kernel.release
    make "$@" INSTALL_MOD_PATH=/tmp/modules INSTALL_MOD_STRIP=1 DEPMOD=true modules_install
    release=$(cat /artifacts/kernel.release)
    rm -f "/tmp/modules/lib/modules/$release/build" "/tmp/modules/lib/modules/$release/source"
    tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
      -C /tmp/modules -cf /artifacts/modules.tar lib/modules
    cp arch/x86/boot/bzImage /artifacts/bzImage
    {
      printf "toolchain=%s\n" "$TOOLCHAIN_ID"
      printf "source_sha256=%s\n" "$(sha256sum /kernel.tar.xz | cut -d " " -f 1)"
      printf "config_sha256=%s\n" "$(sha256sum /kernel.config | cut -d " " -f 1)"
    } > /artifacts/kernel.provenance
    cd /artifacts
    sha256sum bzImage modules.tar kernel.release kernel.provenance > SHA256SUMS
  '
mv -- "$stage" "$output"
trap - EXIT
printf '%s\n' "$output"
