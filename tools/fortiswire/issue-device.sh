#!/bin/sh
# Run inside the disposable issuer's private directory. No input paths from the device.
set -eu
umask 077
test "$(wc -c <challenge)" -eq 32
test "$(wc -c <device.der)" -eq 91
test "$(wc -c <proof)" -le 72
# Exact DER SubjectPublicKeyInfo for uncompressed prime256v1.
test "$(head -c 27 device.der | od -An -v -tx1 | tr -d ' \n')" = 3059301306072a8648ce3d020106082a8648ce3d03010703420004
openssl pkey -pubin -inform DER -in device.der -pubcheck -noout
openssl pkey -pubin -inform DER -in device.der -out device.pub
# Atomic claim before verification. Retrying requires a new enrollment.
mv challenge claimed
{ printf 'FortisWire enrollment v1\n'; cat claimed device.der; } > transcript
openssl dgst -sha256 -verify device.pub -signature proof transcript
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
  'extendedKeyUsage=clientAuth' 'subjectAltName=DNS:client.test' > device.ext
openssl x509 -new -force_pubkey device.pub -subj /CN=client.test -days 1 \
  -CA ca.pem -CAkey ca.key -CAcreateserial -extfile device.ext -out device.pem
openssl verify -purpose sslclient -CAfile ca.pem device.pem
