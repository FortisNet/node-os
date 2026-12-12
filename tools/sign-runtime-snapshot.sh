#!/bin/sh
# Sign the source-built runtime with the project key on an offline Linux host.
set -eu

[ "$#" -eq 4 ] || {
  echo "Usage: $0 PINNED_SNAPSHOT SOURCE_ARTIFACTS APK_PRIVATE_KEY NEW_SNAPSHOT_DIRECTORY" >&2
  exit 2
}
[ "$(id -u)" -eq 0 ] || { echo 'The APK installation checks require root.' >&2; exit 2; }
base=$(CDPATH='' cd -- "$1" && pwd)
inputs=$(CDPATH='' cd -- "$2" && pwd)
key=$(CDPATH='' cd -- "$(dirname -- "$3")" && pwd)/$(basename -- "$3")
output=$(CDPATH='' cd -- "$(dirname -- "$4")" && pwd)/$(basename -- "$4")
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "Snapshot already exists: $output" >&2
  exit 2
fi
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
public=$repo/image/apk-repository-public.pem
work=$(mktemp -d "$(dirname -- "$output")/.fortis-runtime-signing.XXXXXXXX")
cleanup() { find "$work" -depth -delete; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
openssl pkey -in "$key" -pubout -outform DER -out "$work/derived.der"
openssl pkey -pubin -in "$public" -outform DER -out "$work/pinned.der"
cmp -s "$work/derived.der" "$work/pinned.der" || {
  echo 'The private key does not match the pinned Fortis APK public key.' >&2
  exit 1
}

cd "$repo"
export PYTHONDONTWRITEBYTECODE=1
for architecture in x86_64 aarch64; do
  python3 -m tools.stage_runtime_snapshot "$base" "$inputs/$architecture"     "$architecture" "$key" "$public" "$work/$architecture"
done

mkdir "$work/final"
for architecture in x86_64 aarch64; do
  mv "$work/$architecture/$architecture" "$work/$architecture/$architecture.tsv" "$work/final/"
done
mv "$work/x86_64/busybox-vm.tsv" "$work/x86_64/project.pub" "$work/x86_64/legacy-keys" "$work/final/"
(cd "$work/final"; sha256sum x86_64/Packages.adb aarch64/Packages.adb > INDEX_SHA256SUMS)
mv -T "$work/final" "$output"
printf '%s\n' "$output"
