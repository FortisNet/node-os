"""Disposable Linux container only. No host networking, driver or real identity."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

def run(*args, data=None, ok=True):
    reply = subprocess.run(args, input=data, text=True, capture_output=True, timeout=45)
    assert (reply.returncode == 0) == ok, (args[0], reply.returncode, reply.stderr[-300:])
    return reply.stdout

def gateway(command, data=None, ok=True):
    return run('/work/build/native-controller', 'unused', 'vpn', command, data=data, ok=ok)

assert Path('/.dockerenv').exists() and os.getuid() == 0 and os.environ.get('DISPOSABLE_NODE') == 'yes'
base = Path('/var/lib/fortis/fortiswire')
marker = Path('/etc/fortis/fortiswire.enabled')
assert not base.exists() and not marker.exists()
base.parent.mkdir(parents=True)
marker.parent.mkdir()
programs = Path('/usr/libexec/fortis')
programs.mkdir(parents=True)
(programs / 'fortiswired').symlink_to('/bin/false')
agent = programs / 'fortis-register'
agent.write_text('#!/bin/sh\necho \'{"did":"fixture","publicIdentity":"demo"}\'\n')
agent.chmod(0o755)
gateway('enrollment', ok=False)
request = json.loads(gateway('enable'))
assert request == json.loads(gateway('enable'))
assert not request['enabled'] and not marker.exists()
assert hashlib.sha256((request['identity'] + request['publicKey']).encode()).hexdigest() == request['fingerprint']
assert 'PRIVATE' not in str(request) and (base / 'server.key').stat().st_mode & 0o777 == 0o600
os.chdir('/tmp')
Path('key.pub').write_text(request['publicKey'])
run('openssl','req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
    '-keyout','ca.key','-out','ca.pem','-subj','/CN=Test','-days','200','-addext','basicConstraints=critical,CA:TRUE')
Path('ext').write_text('extendedKeyUsage=serverAuth\nsubjectAltName=DNS:server.test\n')
leaf = run('openssl','x509','-new','-force_pubkey','key.pub','-CA','ca.pem','-CAkey','ca.key',
           '-days','120','-subj','/CN=server.test','-extfile','ext')
bundle = dict(gateway='192.0.2.4',interface='eth0',fingerprint=request['fingerprint'],certificate=leaf,
              ca=Path('ca.pem').read_text(),productCa=Path('ca.pem').read_text(),
              admission='dual-v1 '+'a'*64,lease='fortisauth-v1 '+'b'*64,
              registration=json.dumps(dict(id='de-a',country='DE',city='Frankfurt',region='Hesse')))
for change in [dict(fingerprint='other'),dict(interface='../bad'),dict(interface='lo'),dict(interface='fwpoint0'),dict(certificate=bundle['ca'])]:
    gateway('activate',json.dumps(bundle | change),ok=False)
    assert not marker.exists()
gateway('activate',json.dumps(bundle))
assert marker.exists() and json.loads(gateway('enrollment'))['enabled']
assert (base/'gateway.conf').read_text().split()==['token-exit',bundle['gateway']]+['roam']*32
gateway('activate',json.dumps(bundle),ok=False)
gateway('quiesce',ok=False)
worker = programs / 'fortiswired'
worker.unlink()
for drain, clients in [(False,0),(True,1),(True,0)]:
    status = json.dumps(dict(drain=drain,connected=clients))
    worker.write_text("#!/bin/sh\necho '"+status+"'\n")
    worker.chmod(0o755)
    gateway('quiesce',ok=drain and clients==0)
    assert marker.exists() == (not drain or clients!=0)
assert json.loads(gateway('enrollment'))['fingerprint']==request['fingerprint']
gateway('activate',json.dumps(bundle))
gateway('disable')
assert not marker.exists() and (base/'server.key').exists()
gateway('enable',ok=False)
print('PASS local enrollment, key continuity, activation, invalid input and retirement')
