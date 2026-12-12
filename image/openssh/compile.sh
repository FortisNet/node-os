#!/bin/sh
# Build the portable SSH server, helpers and recovery commands.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728 CC=gcc
mkdir /tmp/source /tmp/dependencies
for component in openssl zlib; do
  (cd "/runtime/$component" && sha256sum -c SHA256SUMS)
  tar -xf "/runtime/$component/$component.tar" -C /tmp/dependencies
done
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
while IFS= read -r patch_name; do
  patch -p1 --batch < "/recipe/patches/$patch_name"
done < /recipe/patches/series
autoreconf
export CPPFLAGS="-I/tmp/dependencies/usr/include"
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now -L/tmp/dependencies/usr/lib"
export LD_LIBRARY_PATH=/tmp/dependencies/usr/lib
./configure --prefix=/usr --sysconfdir=/etc/ssh --libexecdir=/usr/lib/ssh \
  --with-pid-dir=/run --with-privsep-path=/var/empty --with-privsep-user=sshd \
  --without-pam --without-kerberos5 --disable-utmp --disable-wtmp --disable-lastlog
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install-nokeys
install -m 0644 /recipe/sshd_config /tmp/stage/etc/ssh/sshd_config
/tmp/stage/usr/sbin/sshd -V
test -x /tmp/stage/usr/lib/ssh/sshd-auth
test -x /tmp/stage/usr/lib/ssh/sshd-session
test -x /tmp/stage/usr/bin/ssh-keygen
unset LD_LIBRARY_PATH
if readelf -d /tmp/stage/usr/sbin/sshd | grep -q '/tmp/dependencies'; then
  echo 'The SSH server has a build-only library path.' >&2
  exit 1
fi
{
  cd /recipe/patches
  sha256sum series
  while IFS= read -r patch_name; do sha256sum "$patch_name"; done < series
} > /tmp/recipe-provenance
/support/stage-runtime-library openssh etc usr var
