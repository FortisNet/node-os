#!/usr/bin/env sh
# Try this checkout's orchestrator in a container on this computer, without
# building the release images: the published container image, with the
# orchestrator and the fortis command built from this checkout on top.
#
#   build-dev-image.sh [TAG]    the image to make, fortis-node-os:dev by default
#
# The node release inside is the published image's. Everything the
# orchestrator does (the pages, the JSON, the console, updates) is this
# checkout's. Built for this computer's own processor (arm64 or amd64), so
# image/test-container.sh can start it:
#
#   ./image/build-dev-image.sh
#   ./image/test-container.sh fortis-node-os:dev --keep
#
# Not a release: unsigned, not audited, and named so it is never mistaken
# for one. The orchestrator says "dev" as its version.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
tag=${1:-fortis-node-os:dev}
base=ghcr.io/fortisnet/node-os:latest
case "$(docker version --format '{{.Server.Arch}}')" in
  arm64) platform=linux/arm64 ;;
  amd64) platform=linux/amd64 ;;
  *) echo 'Docker here is neither arm64 nor amd64.' >&2; exit 2 ;;
esac
out=$root/build/dev-image
mkdir -p "$out"
"$root/tools/fetch-mbedtls.sh"

# The orchestrator, static and hardened as a release build makes it, from this checkout.
docker build -q --platform "$platform" -t fortis-node-os-release:local-dev - < "$root/tools/Dockerfile.release" >/dev/null
docker run --rm --platform "$platform" -v "$root:/input:ro" -v "$out:/output" fortis-node-os-release:local-dev sh -euc '
  for entry in Makefile orchestrator sandbox lib keys third_party tests tools image assets verify.py; do
    cp -a "/input/$entry" /work/
  done
  mkdir -p .deps && cp /input/.deps/mbedtls-3.6.7.tar.bz2 .deps/
  hardening_c=$(make -s -f tools/hardening.mk c)
  hardening_cxx=$(make -s -f tools/hardening.mk cxx)
  hardening_link=$(make -s -f tools/hardening.mk link)
  make -j"$(nproc)" BUILD=build-release ORCHESTRATOR_VERSION=dev DEPENDENCY_CFLAGS="$hardening_c" \
    CXXFLAGS="-Os -std=c++23 -fno-rtti -ffp-contract=off $hardening_cxx $hardening_link -Wl,-z,stack-size=2097152 -Wall -Wextra -Wpedantic -Werror" \
    build-release/native-controller >/tmp/build.log 2>&1 || { tail -40 /tmp/build.log; exit 1; }
  strip -o /output/native-controller build-release/native-controller
'

# The published image, with them on top.
docker pull -q --platform "$platform" "$base" >/dev/null
cp "$root/image/files/fortis" "$out/fortis"
cat > "$out/Dockerfile" <<EOF
FROM $base
COPY --chmod=755 native-controller /usr/libexec/fortis/native-controller
COPY --chmod=755 fortis /usr/sbin/fortis
LABEL io.fortisnet.image.note="development build: the published image with this checkout's orchestrator"
EOF
docker build -q --platform "$platform" -t "$tag" "$out" >/dev/null
echo "Built $tag. Start it with: ./image/test-container.sh $tag --keep"
