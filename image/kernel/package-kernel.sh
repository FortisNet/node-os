#!/bin/sh
# Run with APK tools v3 in an offline Linux environment. A maintainer can
# supply the dedicated private key when running the same recipe offline.
set -eu
umask 022
export APK_CONFIG=/dev/null LC_ALL=C TZ=UTC
export SOURCE_DATE_EPOCH=1796039728

fail() { echo "$*" >&2; exit 1; }

[ "$#" -eq 3 ] || [ "$#" -eq 4 ] ||
  fail "Usage: $0 KERNEL_ARTIFACTS APK_REVISION OUTPUT_DIRECTORY [APK_SIGNING_KEY]"
artifacts=$(CDPATH='' cd -- "$1" && pwd)
revision=$2
output=$(CDPATH='' cd -- "$3" && pwd)
case "$revision" in ''|*[!0-9]*) fail "The APK revision must be an integer." ;; esac
if [ "$#" -eq 4 ]; then
  [ -f "$4" ] || fail "The APK signing key is missing."
  set -- --sign-key "$4"
else
  set --
fi

for file in SHA256SUMS bzImage kernel.release kernel.provenance; do
  if [ ! -f "$artifacts/$file" ] || [ -L "$artifacts/$file" ]; then
    fail "Kernel artifact is missing or invalid: $file"
  fi
done
(
  cd "$artifacts"
  [ "$(awk '{print $2}' SHA256SUMS)" = "$(printf '%s\n' bzImage kernel.release kernel.provenance)" ] ||
    fail "Unexpected kernel checksum manifest."
  sha256sum -c SHA256SUMS >&2
)
release=$(awk '
  NR != 1 || $0 !~ /^[0-9]+\.[0-9]+\.[0-9]+-fortis$/ { exit 1 }
  { print }
  END { if (!NR) exit 1 }
' "$artifacts/kernel.release") || fail "Invalid Fortis kernel release."
version=${release%-fortis}-r$revision
name=fortis-linux
filename=$name-$version.apk

work=$(mktemp -d "$output/.fortis-kernel-apk.XXXXXXXX")
cleanup() { find "$work" -depth -delete; }
trap cleanup EXIT
trap 'exit 1' INT HUP TERM
payload=$work/root/usr/lib/fortis/kernel
mkdir -p "$payload"
for file in SHA256SUMS bzImage kernel.release kernel.provenance; do
  install -m 644 "$artifacts/$file" "$payload/$file"
done
find "$work/root" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
apk mkpkg --network=no --files "$work/root" --output "$work/$filename" \
  --info "name:$name" --info "version:$version" --info arch:x86_64 \
  --info "build-time:$SOURCE_DATE_EPOCH" --info license:GPL-2.0-only "$@"
ln -T "$work/$filename" "$output/$filename"
printf '%s\t%s\n' "$name" "$version"
