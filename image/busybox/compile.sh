#!/bin/sh
# Build the three executable payloads from a single Alpine BusyBox recipe.
# Read source inputs mounted read-only and write candidates to /output.
set -eu

export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728 KCONFIG_NOTIMESTAMP=1
set -- -Os -fstack-protector-strong -D_FORTIFY_SOURCE=2
export LDFLAGS="-Wl,-z,relro,-z,now"
cd /tmp
tar -xf /inputs/aports.tar.gz "aports-$APORTS_COMMIT/main/busybox"
srcdir=/tmp/aports-$APORTS_COMMIT/main/busybox
export srcdir
tar -xf /inputs/source.tar -C /tmp
export BOOTSTRAP=
cd "$srcdir"
# The recipe provides the patch order and the base configuration.
source=
pkgver=
# shellcheck source=/dev/null
. ./APKBUILD
: "${source:?missing recipe sources}" "${pkgver:?missing recipe version}"
builddir=/tmp/busybox-$pkgver
cd "$builddir"
for entry in $source; do
  case "$entry" in
    *.patch) patch -p1 --batch --forward < "$srcdir/$entry" ;;
  esac
done
patch -p1 --batch --forward < /recipe/CVE-2025-60876.patch

profile=${FORTIS_BUSYBOX_PROFILE:-default}
case "$profile" in
  default) cp "$srcdir/busyboxconfig" .config ;;
  vm) perl /recipe/vm-config.pl /recipe/vm-applets "$srcdir/busyboxconfig" > .config ;;
  *) echo "Unknown BusyBox profile: $profile" >&2; exit 2 ;;
esac
make silentoldconfig
utmps_cflags=$(pkg-config --cflags --static libutmps)
utmps_libs="-Wl,--push-state,-Bstatic $(pkg-config --libs --static libutmps) -Wl,--pop-state"
make -j"$BUILD_JOBS" CONFIG_EXTRA_CFLAGS="$utmps_cflags $*" CONFIG_EXTRA_LDLIBS="$utmps_libs"

# Match the package's bbsuid and ssl_client companion binaries.
gcc "$@" "$LDFLAGS" "$srcdir/bbsuid.c" -o /output/bbsuid
gcc "$@" "$srcdir/ssl_client.c" -o /output/ssl_client "$LDFLAGS" -lssl -lcrypto
strip /output/bbsuid /output/ssl_client
cp busybox /output/busybox
# Alpine's base links utmps into BusyBox. The release rootfs has no shared
# libutmps, so reject a candidate that would fail before the shell starts.
needed=$(readelf -d /output/busybox | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p')
case "$needed" in
  libc.musl-*.so.1) ;;
  *) printf 'Unexpected BusyBox runtime libraries: %s\n' "$needed" >&2; exit 1 ;;
esac

/output/busybox --list-path > /output/busybox.paths
/output/busybox sh -ec 'test -r /etc/alpine-release'
applets=$(/output/busybox --list)
if [ "$profile" = vm ]; then
  while IFS= read -r name; do
    case "$name" in ''|\#*) continue ;; esac
    printf '%s\n' "$applets" | grep -Fxq "$name" ||
      { echo "Missing recovery applet: $name" >&2; exit 1; }
  done < /recipe/vm-applets
  # Reject a Kconfig selection that silently brings the full suite back.
  [ "$(printf '%s\n' "$applets" | wc -l)" -le 120 ] ||
    { echo 'Too many BusyBox applets in the VM profile.' >&2; exit 1; }
fi
for applet in ash mdev syslogd udhcpc wget; do
  printf '%s\n' "$applets" | grep -Fxq "$applet"
done
# A raw space is invalid in an HTTP request target. Check that wget
# rejects it as invalid input before trying to connect.
if /output/busybox wget --spider 'http://127.0.0.1:1/example path' > /tmp/wget-check 2>&1; then
  echo "wget accepted an unencoded space in a URL" >&2
  exit 1
fi
grep -Fq 'Unencoded control character found in the URL' /tmp/wget-check

{
  printf 'toolchain=%s\naports_commit=%s\n' "$TOOLCHAIN_ID" "$APORTS_COMMIT"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
  printf 'aports_sha256=%s\n' "$(sha256sum /inputs/aports.tar.gz | cut -d ' ' -f 1)"
  printf 'patch_sha256=%s\n' "$(sha256sum /recipe/CVE-2025-60876.patch | cut -d ' ' -f 1)"
  if [ "$profile" = vm ]; then
    printf 'profile=vm\n'
    printf 'applet_manifest_sha256=%s\n' "$(sha256sum /recipe/vm-applets | cut -d ' ' -f 1)"
  fi
} > /output/busybox.provenance
cd /output
sha256sum busybox bbsuid ssl_client busybox.provenance busybox.paths > SHA256SUMS
