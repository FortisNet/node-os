#!/bin/sh
# Run with APK tools v3 and networking disabled. Older build outputs without
# an applet list require the target architecture.
set -eu
umask 022
export APK_CONFIG=/dev/null LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728

fail() { echo "$*" >&2; exit 1; }

[ "$#" -eq 3 ] || [ "$#" -eq 4 ] ||
  fail "Usage: $0 BUSYBOX_ARTIFACTS APORTS_ARCHIVE NEW_OUTPUT_DIRECTORY [APK_SIGNING_KEY]"
artifacts=$(CDPATH='' cd -- "$1" && pwd)
aports=$(CDPATH='' cd -- "$(dirname -- "$2")" && pwd)/$(basename -- "$2")
output=$(CDPATH='' cd -- "$(dirname -- "$3")" && pwd)/$(basename -- "$3")
if [ -e "$output" ] || [ -L "$output" ]; then
  fail "Output already exists: $output"
fi
if [ "$#" -eq 4 ]; then
  [ -f "$4" ] || fail "The APK signing key is missing."
  sign_key=$4
else
  sign_key=
fi
elf_machine() { od -An -tu1 -j 18 -N 2 "$1" | awk '{print $1,$2}'; }
machine=$(elf_machine "$artifacts/busybox")
case "$machine" in
  '62 0') arch=x86_64 ;;
  '183 0') arch=aarch64 ;;
  *) fail "Unsupported BusyBox ELF machine: $machine" ;;
esac
for executable in bbsuid ssl_client; do
  [ "$(elf_machine "$artifacts/$executable")" = "$machine" ] ||
    fail "Unexpected architecture for $executable."
done
(
  cd "$artifacts"
  expected=$(printf '%s\n' busybox bbsuid ssl_client busybox.provenance)
  if [ -f busybox.paths ]; then
    expected=$(printf '%s\n' "$expected" busybox.paths)
  fi
  [ "$(awk '{print $2}' SHA256SUMS)" = "$expected" ] || fail "Unexpected BusyBox checksum manifest."
  sha256sum -c SHA256SUMS >&2
)
recipe=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
commit=$(sed -n 's/^aports_commit=//p' "$artifacts/busybox.provenance")
digest=$(sed -n 's/^aports_sha256=//p' "$artifacts/busybox.provenance")
legacy=no
if [ -n "$commit" ] || [ -n "$digest" ]; then
  legacy=yes
  printf '%s\n' "$commit" | grep -Eq '^[0-9a-f]{40}$' || fail "Invalid aports commit in BusyBox provenance."
  [ "$digest" = "$(sha256sum "$aports" | cut -d ' ' -f 1)" ] ||
    fail "The aports archive differs from the BusyBox build input."
else
  recipe_sha256=$(cd "$recipe" && sha256sum busyboxconfig bbsuid.c ssl_client.c patches/* | sha256sum | cut -d ' ' -f 1)
  grep -Fxq "recipe_sha256=$recipe_sha256" "$artifacts/busybox.provenance" ||
    fail "The checked-in BusyBox recipe differs from the build input."
  upstream=$(python3 - "$recipe/../sources.json" "$artifacts/busybox.provenance" <<'PYTHON'
import json
from pathlib import Path
import sys

sources = {entry["name"]: entry for entry in json.loads(Path(sys.argv[1]).read_text())["sources"]}
provenance = dict(line.split("=", 1) for line in Path(sys.argv[2]).read_text().splitlines())
for source, key in (("busybox", "source_sha256"), ("skalibs", "skalibs_sha256"), ("utmps", "utmps_sha256")):
    if provenance.get(key) != sources[source]["sha256"]:
        sys.exit(f"BusyBox build used an unexpected {source} digest.")
print(sources["busybox"]["version"])
PYTHON
  )
fi

work=$(mktemp -d "$(dirname -- "$output")/.fortis-busybox-apk.XXXXXXXX")
cleanup() { find "$work" -depth -delete; }
trap cleanup EXIT
trap 'exit 1' INT HUP TERM
mkdir "$work/packages" "$work/aports"
if [ "$legacy" = yes ]; then
  src=$work/aports/aports-$commit/main/busybox
  tar -xf "$aports" -C "$work/aports" "aports-$commit/main/busybox"
  upstream=$(sed -n 's/^pkgver=//p' "$src/APKBUILD")
  revision=0
else
  src=$recipe/files
  revision=100
fi
printf '%s\n' "$upstream" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' ||
  fail "Invalid BusyBox version in the pinned package recipe."
profile=$(sed -n 's/^profile=//p' "$artifacts/busybox.provenance")
case "$profile" in
  '') ;;
  vm)
    manifest_sha256=$(sha256sum "$recipe/vm-applets" | cut -d ' ' -f 1)
    grep -Fxq "applet_manifest_sha256=$manifest_sha256" "$artifacts/busybox.provenance" ||
      fail "The BusyBox VM applet manifest differs from the build input."
    revision=$((revision + 1))
    ;;
  *) fail 'Unsupported BusyBox profile in build provenance.' ;;
esac
version=${upstream}_p1-r$revision
libc=so:libc.musl-$arch.so.1

package() {
  name=$1
  shift
  if [ -n "$sign_key" ]; then set -- "$@" --sign-key "$sign_key"; fi
  find "$work/root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
  apk mkpkg --network=no --files "$work/root" --output "$work/packages/$name-$version.apk" \
    --info "name:$name" --info "version:$version" --info "arch:$arch" \
    --info "build-time:$SOURCE_DATE_EPOCH" --info license:GPL-2.0-only --info origin:busybox "$@"
  printf '%s\t%s\n' "$name" "$version" >> "$work/packages/packages.tsv"
  find "$work/root" -depth -delete
}

root=$work/root
install -Dm755 "$artifacts/busybox" "$root/bin/busybox"
install -Dm644 "$artifacts/busybox.provenance" "$root/usr/share/fortis/busybox.provenance"
install -Dm644 "$src/securetty" "$root/etc/securetty"
install -Dm644 "$src/acpid.logrotate" "$root/etc/logrotate.d/acpid"
install -Dm644 "$src/udhcpc.conf" "$root/etc/udhcpc/udhcpc.conf"
install -Dm755 "$src/default.script" "$root/usr/share/udhcpc/default.script"
install -Dm775 "$src/dad.if-up" "$root/etc/network/if-up.d/dad"
for hook in if-down.d if-post-down.d if-post-up.d if-pre-down.d if-pre-up.d; do
  mkdir -p "$root/etc/network/$hook"
done
mkdir -p "$root/etc/busybox-paths.d"
paths=$root/etc/busybox-paths.d/busybox
if [ -f "$artifacts/busybox.paths" ]; then
  install -m 644 "$artifacts/busybox.paths" "$paths"
else
  [ "$arch" = "$(apk --print-arch)" ] || fail "A checked BusyBox applet list is required for cross-packaging."
  "$root/bin/busybox" --list-path > "$paths"
fi
[ -s "$root/etc/busybox-paths.d/busybox" ] || fail "BusyBox did not produce an applet path list."
package busybox --info "depends:$libc" --info "provides:cmd:busybox=$version"

mkdir -p "$root/bin"
ln -s /bin/busybox "$root/bin/sh"
package busybox-binsh --info "depends:busybox=$version" --info "provides:/bin/sh cmd:sh=$version"

install -Dm4111 "$artifacts/bbsuid" "$root/bin/bbsuid"
package busybox-suid --info "depends:busybox=$version $libc" --info "provides:cmd:bbsuid=$version"

if [ "$profile" != vm ]; then
  for service in acpid crond klogd loadkmap ntpd rdate syslog watchdog; do
    install -Dm755 "$src/$service.initd" "$root/etc/init.d/$service"
    if [ -f "$src/$service.confd" ]; then
      install -Dm644 "$src/$service.confd" "$root/etc/conf.d/$service"
    fi
  done
  install -Dm755 "$src/acpid-poweroff.sh" "$root/etc/acpi/PWRF/00000080"
  package busybox-openrc --info 'depends:openrc>=0.24.1-r6'

  install -Dm755 "$src/mdev.initd" "$root/etc/init.d/mdev"
  package busybox-mdev-openrc --info 'depends:openrc>=0.24.1-r6 mdev-conf' --info provides:dev-openrc
fi

install -Dm755 "$artifacts/ssl_client" "$root/usr/bin/ssl_client"
package ssl_client --info "depends:$libc so:libcrypto.so.3 so:libssl.so.3" \
  --info "provides:cmd:ssl_client=$version"

mv -T "$work/packages" "$output"
