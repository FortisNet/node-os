#!/usr/bin/env sh
# Fetch the FortisWire gateway package for the x86-64 disk image, and check it.
#
#   fetch-fortiswire-gateway.sh [NEW_OUTPUT_FOLDER] [PIN_FILE]
#
# image/fortiswire-gateway.conf holds KEY=VALUE lines:
#
#   source=https://...       the release that "Sign FortisWire gateway" made
#   revision=...             the FortisWire commit it was built from
#   manifest_sha256=...      the SHA-256 of its SHA256SUMS file
#
# The package is kept only if its manifest is the pinned one, is signed by
# the key in release-public.pem, and names exactly the files downloaded. The
# place it comes from is not trusted. build-image.sh checks it all again.
set -eu
image_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
output=${1:-$image_dir/../dist/fortiswire-gateway}
conf=${2:-$image_dir/fortiswire-gateway.conf}
[ -f "$conf" ] || { echo "Missing $conf: no gateway package is pinned." >&2; exit 2; }
[ ! -e "$output" ] || { echo "$output already exists." >&2; exit 2; }
setting() { sed -n "s/^$1=//p" "$conf" | head -n 1; }
store=$(setting source)
revision=$(setting revision)
pinned=$(setting manifest_sha256)
case "$store" in
  https://*) ;;
  file:///*) [ "${FORTIS_ALLOW_LOCAL_STORE:-}" = 1 ] || { echo 'The source must be an https address.' >&2; exit 2; } ;;
  *) echo 'The source must be an https address.' >&2; exit 2 ;;
esac
printf '%s\n' "$revision" | grep -Eq '^[0-9a-f]{40}$' || { echo 'The pin names no full FortisWire commit.' >&2; exit 2; }
printf '%s\n' "$pinned" | grep -Eq '^[0-9a-f]{64}$' || { echo 'The pin names no manifest SHA-256.' >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/package"
fetch() {
  case "$store" in
    file://*) cp -- "${store#file://}/$1" "$work/package/$1" ;; # The gate has no curl.
    *) curl --fail --silent --show-error --location --retry 3 --proto '=https' --max-filesize 67108864 \
         --output "$work/package/$1" "$store/$1" ;;
  esac
}
fetch SHA256SUMS
fetch SHA256SUMS.sig
# Check the hash before using any file name from the manifest.
actual=$(openssl dgst -sha256 -r "$work/package/SHA256SUMS" | cut -d ' ' -f 1)
[ "$actual" = "$pinned" ] || { echo 'The downloaded gateway manifest is not the pinned one.' >&2; exit 1; }
sed -n 's/^[0-9a-f]\{64\}  \([A-Za-z0-9_-][A-Za-z0-9._-]*\)$/\1/p' "$work/package/SHA256SUMS" > "$work/names"
while IFS= read -r name; do fetch "$name"; done < "$work/names"
python3 -B "$image_dir/stage-fortiswire.py" "$work/package" "$work/staged" "$pinned"
[ "$(cat "$work/package/REVISION")" = "$revision" ] ||
  { echo 'The gateway was built from another FortisWire commit.' >&2; exit 1; }
mkdir -p "$(dirname -- "$output")"
cp -R "$work/package" "$output"
echo "FortisWire gateway $revision, verified: $output"
