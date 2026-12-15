#!/bin/sh
# Run inside the disposable issuer's private directory. No input paths from the device.
set -eu
umask 077
# A private directory is one issuance. An exclusive link prevents a second
# claimant from replacing the first challenge, even if the input is recreated.
python3 - <<'PYTHON'
import os
import stat
import time

st = os.stat("challenge", follow_symlinks=False)
if not stat.S_ISREG(st.st_mode) or st.st_size != 32 or st.st_nlink != 1:
    raise SystemExit("Invalid enrollment challenge")
try:
    os.link("challenge", "claimed", follow_symlinks=False)
except FileExistsError:
    raise SystemExit("Enrollment already claimed")
os.unlink("challenge")
age = time.time_ns() - st.st_mtime_ns
if not 0 <= age < 600 * 1_000_000_000:
    raise SystemExit("Enrollment expired or issuer clock invalid")
PYTHON
test "$(wc -c <device.der)" -eq 91
test "$(wc -c <proof)" -le 72
# Exact DER SubjectPublicKeyInfo for uncompressed prime256v1.
test "$(head -c 27 device.der | od -An -v -tx1 | tr -d ' \n')" = 3059301306072a8648ce3d020106082a8648ce3d03010703420004
openssl pkey -pubin -inform DER -in device.der -pubcheck -noout
openssl pkey -pubin -inform DER -in device.der -out device.pub
{ printf 'FortisWire enrollment v1\n'; cat claimed device.der; } > transcript
openssl dgst -sha256 -verify device.pub -signature proof transcript
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
  'extendedKeyUsage=clientAuth' 'subjectAltName=DNS:client.test' > device.ext
openssl x509 -new -force_pubkey device.pub -subj /CN=client.test -days 1 \
  -CA ca.pem -CAkey ca.key -CAcreateserial -extfile device.ext -out device.pem
openssl verify -purpose sslclient -CAfile ca.pem device.pem
