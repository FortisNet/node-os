#!/usr/bin/env sh
# Populate an empty Linux root from one locally staged APK v3 snapshot.
# Run as root in a Docker container with networking disabled.
set -eu
export LC_ALL=C
export APK_CONFIG=/dev/null

fail() { echo "$*" >&2; exit 1; }

[ "$#" -eq 5 ] || [ "$#" -eq 6 ] ||
  fail "Usage: $0 SNAPSHOT APK_PUBLIC_KEY ARCHITECTURE LOCK_TSV EMPTY_ROOT [VENDOR_APK_KEYS]"
vendor_keys=${6:-}
case "$3" in
  x86_64|aarch64) architecture=$3 ;;
  *) fail "Unsupported APK architecture: $3" ;;
esac
snapshot=$(CDPATH='' cd -- "$1/$architecture" && pwd)
root=$(CDPATH='' cd -- "$5" && pwd)
[ -z "$(ls -A -- "$root")" ] || fail "The target root must be empty: $root"
[ -f "$2" ] || fail "The APK public key is missing."
awk '
  NR == 1 { if ($0 != "-----BEGIN PUBLIC KEY-----") exit 1; next }
  $0 == "-----END PUBLIC KEY-----" { if (NR < 3 || end) exit 1; end = 1; next }
  end || $0 !~ /^[a-zA-Z0-9+\/=]+$/ { exit 1 }
  END { if (!end) exit 1 }
' "$2" || fail "Expected a PEM file containing one APK public key."

work=$(mktemp -d /tmp/fortis-apk.XXXXXXXX)
cleanup() {
  # Only entries created in this private directory are removed.
  find "$work" -depth -delete
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/keys" "$work/repo" "$work/repo/$architecture"
cp -- "$2" "$work/keys/fortis-apk.pub"
awk -F '\t' '
  NF != 2 || $1 !~ /^[a-zA-Z0-9][a-zA-Z0-9+._-]*$/ ||
  $2 !~ /^[0-9][a-zA-Z0-9._-]*$/ || seen[$1]++ { exit 1 }
  END { if (!NR) exit 1 }
  { print $1 "=" $2 }
' "$4" > "$work/world" || fail "The APK lock requires one package name and version per tab-separated line."

repo=$work/repo/$architecture
stage() {
  if [ ! -f "$snapshot/$1" ] || [ -L "$snapshot/$1" ]; then
    fail "Snapshot file is missing or invalid: $1"
  fi
  apk --keys-dir "$work/keys" --network=no verify "$snapshot/$1" >/dev/null ||
    fail "APK signature verification failed: $1"
  ln -s "$snapshot/$1" "$repo/$1"
}
# Only the Fortis key may authenticate the repository index. Vendor trust
# applies to packages referenced by that already authenticated index.
stage Packages.adb
if [ -n "$vendor_keys" ]; then
  [ -d "$vendor_keys" ] || fail "The vendor APK key directory is missing."
  for key in "$vendor_keys/"*.pub; do
    [ -f "$key" ] || fail "No vendor APK public keys found."
    name=$(basename -- "$key")
    [ "$name" != fortis-apk.pub ] || fail "Vendor key conflicts with the Fortis key filename."
    cp -- "$key" "$work/keys/$name"
  done
fi
set --
while IFS= read -r package; do
  stage "$(printf '%s' "$package" | tr '=' '-').apk"
  set -- "$@" "$package"
done < "$work/world"

# Resolve noarch packages alongside this architecture's index so the
# per-architecture snapshot is self-contained.
printf 'ndx %s\n' "$repo/Packages.adb" > "$work/repositories"
# Starting from an empty root excludes system repositories, trusted keys,
# caches and already-installed dependencies. The lock names the whole closure.
apk --root "$root" --arch "$architecture" --keys-dir "$work/keys" \
  --repositories-file "$work/repositories" --network=no --cache=no --no-scripts \
  add --initdb "$@"

awk -F : '/^P:/ { name=$2 } /^V:/ { print name "=" $2 }' \
  "$root/lib/apk/db/installed" | sort > "$work/installed"
sort "$work/world" > "$work/expected"
cmp -s "$work/expected" "$work/installed" || fail "Installed APK inventory differs from the lock."
