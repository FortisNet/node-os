#!/bin/sh
set -eu
umask 077
issuer=$(cd "$(dirname "$0")" && pwd)/issue-device.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=Test -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.pem
request() {
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
  openssl pkey -in client.key -pubout -outform DER -out device.der
  openssl rand -out challenge 32
  { printf 'FortisWire enrollment v1\n'; cat challenge device.der; } > request
  openssl dgst -sha256 -sign client.key -out proof request
}
deny() {
  if sh "$issuer" >/dev/null 2>&1; then echo 'Unexpected enrollment' >&2; exit 1; fi
  test ! -e device.pem
}
request
sh "$issuer"
openssl x509 -in device.pem -pubkey -noout > issued
cmp issued device.pub
rm device.pem
deny
request
openssl rand -out challenge 32
deny
test ! -e challenge
request
cp proof old
request
mv old proof
deny
request
printf 'x' >> device.der
deny
request
printf 'x' >> challenge
deny
echo "Certificate identity, replay and malformed enrollment checks passed"
