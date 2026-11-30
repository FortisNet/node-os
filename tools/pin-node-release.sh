#!/usr/bin/env sh
# Verify a published FortisNet Node release and prepare an image pin.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
version=${1:?usage: pin-node-release.sh VERSION}
case "$version" in ''|*[!a-zA-Z0-9._-]*|.|..) echo 'Invalid node version.' >&2; exit 2 ;; esac
tag=node-${version#node-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
source=https://github.com/FortisNet/node/releases/download/$tag
for arch in x86_64 aarch64; do
  curl --fail --silent --show-error --location --proto '=https' \
    --output "$work/$arch.manifest" "$source/fortis-node-$arch.manifest"
done
digest() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}
cat > "$work/node-release.conf" <<PIN
# The signed node release bundled in Node OS images.
source=$source
version=$version
manifest_sha256_x86_64=$(digest "$work/x86_64.manifest")
manifest_sha256_aarch64=$(digest "$work/aarch64.manifest")
PIN
"$root/image/fetch-node-release.sh" "$work/verified" "$work/node-release.conf"
cp "$work/node-release.conf" "$root/image/node-release.conf"
echo "Verified and pinned $version. Review and commit image/node-release.conf in a Node OS pull request."
