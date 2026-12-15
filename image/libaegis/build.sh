#!/bin/sh
# Build the runtime library only. Keep the compiler and test executable outside the image.
set -eu
case "$1" in
  x86_64) platform=linux/amd64 ;;
  aarch64) platform=linux/arm64 ;;
  *) exit 2 ;;
esac
out=$2
mkdir -p "$out"
out=$(cd "$out" && pwd)
recipe=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
source_url=https://codeload.github.com/aegis-aead/libaegis/tar.gz/fb173f3ea32e16c1c93c43035804ba6daf3adc59
sha=6b593142ddcbe412dcfdfa108c2ab3d7d62c550607b39441b4304151f32c85cd
curl -fsSL --retry 3 --proto '=https' "$source_url" -o "$out/source.tar.gz"
tools=$(docker build --platform "$platform" -q "$recipe")
docker run --rm --platform "$platform" --network none --cap-drop ALL \
  --user "$(id -u):$(id -g)" -v "$out:/out" -e "SHA=$sha" -e "URL=$source_url" \
  "$tools" sh -ec '
    cd /tmp
    echo "$SHA  /out/source.tar.gz" | sha256sum -c -
    tar xzf /out/source.tar.gz --strip-components=1
    cmake -S . -B build -DCMAKE_BUILD_TYPE=MinSizeRel -DBUILD_SHARED_LIBS=ON \
      -DFAVOR_PERFORMANCE=OFF -DCMAKE_SHARED_LINKER_FLAGS="-Wl,-z,relro,-z,now"
    cmake --build build -j4
    strip --strip-unneeded -o /out/libaegis.so.0 build/libaegis.so.0.9.1
    cc -Isrc/include /check.c -L/out -l:libaegis.so.0 -o check
    LD_LIBRARY_PATH=/out ./check
    cp LICENSE /out/LICENSE
    cd /out
    printf "version=0.9.1\nurl=%s\nsource_sha256=%s\n" "$URL" "$SHA" > provenance
    sha256sum libaegis.so.0 LICENSE provenance > SHA256SUMS
    echo "AEGIS-128L shared library passed on $(uname -m)"
  '
rm "$out/source.tar.gz"
