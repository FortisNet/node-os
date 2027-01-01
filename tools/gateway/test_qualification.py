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
    row = json.loads((d / 'response').read_text())['droplet'] | dict(tags=[], name='my-custom-name')
    (d / 'detail').write_text(json.dumps(dict(droplet=row)))
    (d / 'listing').write_text(json.dumps(dict(droplets=[row], meta=dict(total=1))))
    (d / 'curl').write_text("""#!/bin/sh
case "$*" in
  *per_page*) cat /job/listing;;
  *health.json) cat /job/health;;
  */droplets/123) if test -f /job/gone; then printf 404; exit; fi; if test -e /job/policy; then cat /job/detail; else cat response; fi;;
  *) cat response;;
esac
""")
    (d / 'ssh').write_text("""#!/bin/sh
set -eu
cd /job
case "$*" in
  *'vpn accept'|*'vpn enrollment') cat state;;
  *'vpn activate') cat >received; cp on state;;
  *lifecycle) echo '{"managed":true,"enabled":true,"state":"current"}';;
  *status) if test -e drained; then echo '{"drain":true}'; else echo '{"drain":false}'; fi;;
  *'certificate alpine@192.0.2.45 drain') touch drained;;
  *'certificate alpine@192.0.2.45 resume') test ! -e reject; rm drained;;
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
a=$(printf '%064d' 1)
b=$(printf '%064d' 2)
for bad in "invalid" "$a $a" "$a $(printf '%064d' 0)" "$a $b extra"; do
  echo "$bad" >lab-monitor.pub
  if worker qualify; then exit 1; fi
  test ! -e drained
done
echo "$a $b" >lab-monitor.pub
# An operator-owned maintenance drain must survive a renewal request.
touch drained
if worker qualify; then exit 1; fi
test -e drained && test ! -e rotating && test ! -e installing
cmp previous issued.pem
rm drained
worker qualify
test -e drained
worker qualify
touch reject
if worker qualify; then exit 1; fi
test -e drained && test -e installing
rm reject
worker qualify
test ! -e drained
test ! -f renew-once && test ! -f rotating
grep -q "dual-v1 $a" received
grep -q "fortisauth-v1 $b" received
! cmp -s previous issued.pem || exit 1
openssl verify -CAfile ca.pem -purpose sslserver -verify_hostname server.test issued.pem
echo '{}' >state
if worker qualify; then exit 1; fi
cp off state
mkdir regions
cp city regions/""" + node['region'] + """
echo qualification >policy
echo 888 >image-id
touch fleet certificate
worker discover-lab
test ! -d 123
echo 999 >image-id
echo '{}' >health
worker discover-lab
test ! -d 123
cp listing valid
echo '{"droplets":[],"meta":{"total":1}}' >listing
if worker discover-lab; then exit 1; fi
mv valid listing
health() {
  printf '{"healthy":true,"vpnEnrollment":"%s","generatedMs":%s000}' "$1" "$2" >health
}
health invalid $(date +%s)
if worker discover-lab; then exit 1; fi
health """ + key + """ 1
if worker discover-lab; then exit 1; fi
test ! -d 123
health """ + key + """ $(date +%s)
worker discover-lab
rm health
worker discover-lab
test -s 123/complete
test ! -e 123/ticket
cmp pin 123/known_hosts
sed -i 's/192.0.2.45/192.0.2.46/g' listing
if worker discover-lab; then exit 1; fi
cmp pin 123/known_hosts
echo '{"droplets":[{"id":987,"status":"off"}],"meta":{"total":1}}' >listing
touch gone
echo 1 >123/missing
echo 988 >provider-anchor
worker discover-lab
test ! -e 123/retired
echo 987 >provider-anchor
worker discover-lab
test -s 123/retired
cmp pin 123/known_hosts

"""], check=True)
    output = json.loads((d / 'received').read_text())
    assert output['fingerprint'] == node['fingerprint']
    assert output['certificate'] == (d / '123/issued.pem').read_text()
    assert 'PRIVATE KEY' not in str(output)
    print('PASS isolated issue, drain, reissue, status, invalid identity refusal')
