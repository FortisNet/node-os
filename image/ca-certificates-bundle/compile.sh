#!/bin/sh
# Stage the pinned upstream Mozilla CA extraction.
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796039728
mkdir -p /tmp/stage/etc/ssl/certs /tmp/stage/etc/ssl1.1
install -m 644 /inputs/source.tar /tmp/stage/etc/ssl/certs/ca-certificates.crt
ln -s certs/ca-certificates.crt /tmp/stage/etc/ssl/cert.pem
ln -s ../ssl/cert.pem /tmp/stage/etc/ssl1.1/cert.pem
ln -s ../ssl/certs /tmp/stage/etc/ssl1.1/certs
openssl crl2pkcs7 -nocrl -certfile /tmp/stage/etc/ssl/cert.pem -out /tmp/bundle.p7b
openssl pkcs7 -in /tmp/bundle.p7b -print_certs -noout > /tmp/certificate-subjects
grep -q '^subject=' /tmp/certificate-subjects
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf /output/ca-certificates-bundle.tar etc/ssl etc/ssl1.1
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
} > /output/ca-certificates-bundle.provenance
cd /output
sha256sum ca-certificates-bundle.tar ca-certificates-bundle.provenance > SHA256SUMS
