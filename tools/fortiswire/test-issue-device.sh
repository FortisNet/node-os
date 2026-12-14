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
  # Each case uses a separate issuance directory with the same test CA.
  cd "$(mktemp -d "$tmp/issuer.XXXXXXXX")"
  cp "$tmp/ca.pem" "$tmp/ca.key" .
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
# A recreated challenge must never authorize a second certificate.
cp claimed challenge
deny
request
touch -t 200001010000 challenge
deny
test -f claimed
test ! -e challenge
request
python3 -c 'import os,time; t=time.time()+3600; os.utime("challenge", (t,t))'
deny
request
mv challenge original
ln -s original challenge
deny
request
# Two processes with the same proof must produce exactly one success.
attempt() {
  if sh "$issuer" > "$1.log" 2>&1; then echo issued > "$1.result"; else echo denied > "$1.result"; fi
}
attempt a &
first=$!
attempt b &
second=$!
wait "$first" "$second"
test "$(cat a.result b.result | sort)" = "$(printf 'denied\nissued')"
openssl verify -CAfile ca.pem -purpose sslclient device.pem
request
openssl rand -out challenge 32
deny
test ! -e challenge
request
cp proof "$tmp/old"
request
mv "$tmp/old" proof
deny
request
printf 'x' >> device.der
deny
request
printf 'x' >> challenge
deny
echo "Certificate identity, expiry, concurrent claims, replay and malformed enrollment checks passed"
