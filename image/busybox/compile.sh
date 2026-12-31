#!/bin/sh
# Build the BusyBox shell, applets and compatible helper binaries.
set -eu

export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728 KCONFIG_NOTIMESTAMP=1
set -- -Os -fstack-protector-strong -D_FORTIFY_SOURCE=2
export LDFLAGS="-Wl,-z,relro,-z,now"
for component in skalibs utmps; do
  mkdir "/tmp/$component"
  cd "/tmp/$component"
  tar -xf "/inputs/$component.tar.gz" --strip-components=1
  case "$component" in
    skalibs)
      ./configure --prefix=/tmp/compat --enable-pkgconfig \
        --with-sysdep-devurandom=yes --with-sysdep-posixspawnearlyreturn=no \
        --with-sysdep-procselfexe=/proc/self/exe
      ;;
    utmps)
      ./configure --prefix=/tmp/compat --enable-pkgconfig --enable-utmp \
        --with-include=/tmp/compat/include --with-lib=/tmp/compat/lib \
        --with-sysdeps=/tmp/compat/lib/skalibs/sysdeps
      ;;
  esac
  make -j"$BUILD_JOBS"
  make install
done
(cd /runtime/openssl && sha256sum -c SHA256SUMS)
mkdir /tmp/tls /tmp/busybox
tar -xf /runtime/openssl/openssl.tar -C /tmp/tls
cd /tmp/busybox
tar -xf /inputs/source.tar --strip-components=1
while IFS= read -r entry; do
  patch -p1 --batch --forward < "/recipe/patches/$entry"
done < /recipe/patches/series
patch -p1 --batch --forward < /recipe/CVE-2025-60876.patch

profile=${FORTIS_BUSYBOX_PROFILE:-default}
case "$profile" in
  default) cp "/recipe/busyboxconfig" .config ;;
  vm) perl /recipe/vm-config.pl /recipe/vm-applets "/recipe/busyboxconfig" > .config ;;
  *) echo "Unknown BusyBox profile: $profile" >&2; exit 2 ;;
esac
make silentoldconfig
export PKG_CONFIG_LIBDIR=/tmp/compat/lib/pkgconfig
utmps_cflags=$(pkg-config --cflags --static libutmps)
utmps_libs="-Wl,--push-state,-Bstatic $(pkg-config --libs --static libutmps) -Wl,--pop-state"
make -j"$BUILD_JOBS" CONFIG_EXTRA_CFLAGS="$utmps_cflags $*" CONFIG_EXTRA_LDLIBS="$utmps_libs"

# Match the package's bbsuid and ssl_client companion binaries.
gcc "$@" -Wl,-z,relro,-z,now /recipe/bbsuid.c -o /output/bbsuid
gcc "$@" -Wl,-z,relro,-z,now -I/tmp/tls/usr/include /recipe/ssl_client.c \
  -o /output/ssl_client -L/tmp/tls/usr/lib -lssl -lcrypto
strip /output/bbsuid /output/ssl_client
cp busybox /output/busybox
# Link utmps into BusyBox. The release rootfs has no shared
# libutmps, so reject a candidate that would fail before the shell starts.
needed=$(readelf -d /output/busybox | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p')
case "$needed" in
  libc.musl-*.so.1) ;;
  *) printf 'Unexpected BusyBox runtime libraries: %s\n' "$needed" >&2; exit 1 ;;
esac

/output/busybox --list-path > /output/busybox.paths
/output/busybox sh -ec 'test -d /proc && test -x /output/busybox'
applets=$(/output/busybox --list)
# Keep the HTTP server and CGI out of both profiles.
if printf '%s\n' "$applets" | grep -Fxq httpd; then
  echo 'Unexpected BusyBox HTTP server' >&2
  exit 1
fi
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
# Exercise the finished applet with two local HTTP servers in the isolated builder.
python3 -B /tests/redirect.py /output/busybox
# A raw space is invalid in an HTTP request target. Check that wget
# rejects it as invalid input before trying to connect.
if /output/busybox wget --spider 'http://127.0.0.1:1/example path' > /tmp/wget-check 2>&1; then
  echo "wget accepted an unencoded space in a URL" >&2
  exit 1
fi
grep -Fq 'Unencoded control character found in the URL' /tmp/wget-check

{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
  for component in skalibs utmps; do
    printf '%s_sha256=%s\n' "$component" "$(sha256sum "/inputs/$component.tar.gz" | cut -d ' ' -f 1)"
  done
  printf 'openssl_build_sha256=%s\n' "$(sha256sum /runtime/openssl/SHA256SUMS | cut -d ' ' -f 1)"
  printf 'recipe_sha256=%s\n' "$(cd /recipe && sha256sum busyboxconfig bbsuid.c ssl_client.c patches/* | sha256sum | cut -d ' ' -f 1)"
  printf 'patch_sha256=%s\n' "$(sha256sum /recipe/CVE-2025-60876.patch | cut -d ' ' -f 1)"
  if [ "$profile" = vm ]; then
    printf 'profile=vm\n'
    printf 'applet_manifest_sha256=%s\n' "$(sha256sum /recipe/vm-applets | cut -d ' ' -f 1)"
  fi
} > /output/busybox.provenance
cd /output
sha256sum busybox bbsuid ssl_client busybox.provenance busybox.paths > SHA256SUMS
