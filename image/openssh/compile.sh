#!/bin/sh
# Build the OpenSSH server and its helpers from the signed source release.
# Stage an installation tree without generating host keys.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
cd /tmp
tar -xf /inputs/aports.tar.gz "aports-$APORTS_COMMIT/main/openssh"
srcdir=/tmp/aports-$APORTS_COMMIT/main/openssh
source=
export BOOTSTRAP='' APORTS_BOOTSTRAP=''
# shellcheck source=/dev/null
. "$srcdir/APKBUILD"
: "${source:?missing recipe sources}"
mkdir /tmp/openssh
cd /tmp/openssh
tar -xf /inputs/source.tar --strip-components=1
# Keep the security patches and behavior of the Alpine server this replaces.
for entry in $source; do
  case "$entry" in *.patch) patch -p1 --batch --forward < "$srcdir/$entry" ;; esac
done
autoreconf
CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
LDFLAGS="-Wl,-z,relro,-z,now" \
  ./configure --prefix=/usr --sysconfdir=/etc/ssh --libexecdir=/usr/lib/ssh \
    --with-pid-dir=/run --with-privsep-path=/var/empty --with-privsep-user=sshd \
    --without-pam --without-kerberos5 --disable-utmp --disable-wtmp --disable-lastlog
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install-nokeys
/tmp/stage/usr/sbin/sshd -V
test -x /tmp/stage/usr/lib/ssh/sshd-auth
test -x /tmp/stage/usr/lib/ssh/sshd-session
test -x /tmp/stage/usr/bin/ssh-keygen
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/openssh.tar .
{
  printf 'toolchain=%s\naports_commit=%s\n' "$TOOLCHAIN_ID" "$APORTS_COMMIT"
  cd /inputs
  sha256sum source.tar aports.tar.gz
} > /output/openssh.provenance
cd /output
sha256sum openssh.tar openssh.provenance > SHA256SUMS
