"""Offline qualification against a recorded public enrollment and a real proof verifier."""
import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

worker, verifier, enrollment = [Path(x).resolve() for x in sys.argv[1:]]
node = json.loads(enrollment.read_text())
assert not node['enabled']
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    for file, name in [(worker, 'worker'), (verifier, 'fortis-proof')]:
        shutil.copy(file, d / name)
    for n, role in enumerate(('fleet', 'receipt', 'capacity', 'certificate')):
        key = base64.b64encode(bytes.fromhex('0000000b') + b'ssh-ed25519' +
                               bytes.fromhex('00000020') + bytes([n]) * 32).decode()
        (d / (role + '.pub')).write_text('ssh-ed25519 ' + key + '\n')
    (d / 'pin').write_text('192.0.2.45 ssh-ed25519 ' + key + '\n')
    (d / 'droplet').write_text('123 qualification ' + node['region'] + ' 999\n')
    (d / 'city').write_text('Lab\n')
    (d / 'off').write_text(json.dumps(node))
    (d / 'on').write_text(json.dumps(node | dict(enabled=True)))
    (d / 'response').write_text(json.dumps(dict(droplet=dict(
        id=123, name='qualification', region=dict(slug=node['region']), status='active', image=dict(id=999),
        tags=['vpn'], networks=dict(v4=[dict(type='public', ip_address='192.0.2.45')])))))
    (d / 'curl').write_text('#!/bin/sh\ncat response\n')
    (d / 'ssh').write_text("""#!/bin/sh
set -eu
case "$*" in
  *'vpn accept'|*'vpn enrollment') cat state;;
  *'vpn activate') cat >received; cp on state;;
  *lifecycle) echo '{"managed":true,"enabled":true,"state":"current"}';;
  *status) echo '{"drain":false}';;
  *'vpn drain') touch drained;;
  *'vpn quiesce') test -e drained; cp off state;;
  *) exit 1;;
esac
""")
    for command in ('ssh', 'curl'):
        (d / command).chmod(0o700)
    subprocess.run(['docker', 'run', '--platform', 'linux/amd64', '--network', 'none', '--rm', '-v',
                    tmp + ':/job', '-w', '/job', '--entrypoint', 'sh', 'fw41:local', '-ec', """
export PATH=/job:$PATH
umask 077
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -x509 -days 365 -subj /CN=Lab \
 -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.pem
worker mint > /dev/null
cp pin known_hosts
cp off state
worker qualify
test -s received && test ! -f ticket
worker qualify
test -f complete
cp issued.pem previous
touch renew-once
worker qualify
test -e drained
worker qualify
worker qualify
test ! -f renew-once && test ! -f rotating
! cmp -s previous issued.pem || exit 1
openssl verify -CAfile ca.pem -purpose sslserver -verify_hostname server.test issued.pem
echo '{}' >state
if worker qualify; then exit 1; fi
"""], check=True)
    output = json.loads((d / 'received').read_text())
    assert output['fingerprint'] == node['fingerprint']
    assert output['certificate'] == (d / 'issued.pem').read_text()
    assert 'PRIVATE KEY' not in str(output)
    print('PASS isolated issue, drain, reissue, status, invalid identity refusal')
