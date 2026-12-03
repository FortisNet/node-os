#!/bin/sh
# Run as root in the maintainer's offline Linux signing environment.
set -eu

[ "$#" -eq 2 ] || { echo "Usage: $0 APK_PRIVATE_KEY NEW_SNAPSHOT_DIRECTORY" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "Run with root file ownership in the offline environment." >&2; exit 2; }
bundle=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
key=$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd)/$(basename -- "$1")
output=$(CDPATH='' cd -- "$(dirname -- "$2")" && pwd)/$(basename -- "$2")
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "Snapshot already exists: $output" >&2
  exit 2
fi
cd "$bundle"
sha256sum -c SHA256SUMS >/dev/null
public=$bundle/image/apk-repository-public.pem
work=$(mktemp -d "$(dirname -- "$output")/.fortis-signed-apks.XXXXXXXX")
cleanup() { find "$work" -depth -delete; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
openssl pkey -in "$key" -pubout -outform DER -out "$work/derived.der"
openssl pkey -pubin -in "$public" -outform DER -out "$work/pinned.der"
cmp -s "$work/derived.der" "$work/pinned.der" || { echo "The private key does not match the pinned APK public key." >&2; exit 1; }

export PYTHONDONTWRITEBYTECODE=1
mkdir "$work/final"
for architecture in x86_64 aarch64; do
  python3 -m tools.build_apk_snapshot "$architecture" "inputs/$architecture" \
    "vendor/$architecture" inputs/aports.tar.gz vendor/keys "$key" "$public" "$work/$architecture"
  mkdir "$work/$architecture-root"
  image/install-signed-root.sh "$work/$architecture" "$public" "$architecture" \
    "image/package-locks/$architecture.tsv" "$work/$architecture-root" vendor/keys
  mv -T "$work/$architecture/$architecture" "$work/final/$architecture"
done
(cd "$work/final"; sha256sum x86_64/Packages.adb aarch64/Packages.adb > INDEX_SHA256SUMS)
mv -T "$work/final" "$output"
printf '%s\n' "$output"
