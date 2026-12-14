#!/bin/sh
# Build OpenDoas with the directory-based rules used by existing images.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
export CC=gcc
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export LDFLAGS="-Wl,-z,relro,-z,now"
mkdir /tmp/source /tmp/stage
tar -xf /inputs/source.tar -C /tmp/source --strip-components=1
cd /tmp/source
# Keep the compatibility and hardening patches from the previously shipped build.
for patch_name in configuration-directory.patch manpage-example-path.patch change-PATH.patch rowhammer.patch; do
  patch -p1 --batch < "/recipe/patches/$patch_name"
done
./configure --prefix=/usr --without-pam --with-timestamp --with-doas-confdir
make -j"$BUILD_JOBS"
make DESTDIR=/tmp/stage install
install -d -m 0750 /tmp/stage/etc/doas.d
install -D -m 0640 /dev/null /tmp/stage/etc/doas.conf
# The image assembly supplies the wheel rule under /etc/doas.d.
printf 'permit nopass root\n' > /tmp/doas-test.conf
./doas -C /tmp/doas-test.conf true
(cd /recipe/patches && sha256sum ./*.patch) > /tmp/recipe-provenance
/support/stage-runtime-library doas etc usr
