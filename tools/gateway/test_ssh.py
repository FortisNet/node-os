"""Disposable container only. Exercise OpenSSH, doas, first boot and both host-key checks."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

root = Path(__file__).resolve().parents[2]
if not (os.getenv('FORTIS_DISPOSABLE_GATEWAY') == '1' and os.geteuid() == 0
        and Path('/.dockerenv').exists() and not Path('/etc/fortis').exists()
        and len(Path('/proc/net/route').read_text().splitlines()) == 1):
    raise SystemExit('Run in an empty throwaway container with --network none')


def run(*args):
    return subprocess.run(args, text=True, check=True, stdout=subprocess.PIPE, timeout=25).stdout


def script(name, body):
    file = Path(name)
    file.write_text('#!/bin/sh\nset -eu\n' + body + '\n')
    file.chmod(0o755)


os.umask(0o022)
Path('/job').mkdir(0o700)
os.chdir('/job')
run('useradd', '-m', '-p', '*', '-s', '/bin/sh', 'alpine')
Path('/etc/doas.conf').write_text('permit nopass alpine\n')
Path('/run/sshd').mkdir(exist_ok=True)
run('ssh-keygen', '-A')
for name in ['fleet', 'receipt', 'capacity', 'certificate']:
    run('ssh-keygen', '-q', '-t', 'ed25519', '-f', name, '-N', '')
controller = root / 'build/native-controller'
issuer = root / 'build/fortis-gateway-provision'
guard = Path('/usr/libexec/fortis/gateway-guard')
guard.parent.mkdir(parents=True)
shutil.copy(controller, guard)
share = Path('/usr/share/fortis')
share.mkdir()
(share / 'release-public.pem').touch()
etc = Path('/etc/fortis')
etc.mkdir()
seed = run(issuer, 'mint')
(etc / 'first-boot.conf').write_text(seed + 'FORTIS_HTTPS_IP=127.0.0.1\n')
run(controller, etc / 'orchestrator.conf', 'first-boot')
script('/usr/sbin/fortis', """
case "$*" in
 'vpn enable') touch /enabled;;
 'vpn enrollment') printf '{"fingerprint":"%064d"}\\n' 1;;
 *) exit 1;;
esac""")
Path('droplet').write_text('111 sg-a sgp1 222\n')
response = dict(id=111, name='sg-a', region=dict(slug='sgp1'), image=dict(id=222),
                networks=dict(v4=[dict(type='public', ip_address='127.0.0.1')]), tags=['vpn'], status='active')
script('curl', "echo '" + json.dumps(dict(droplet=response)) + "'")
script('psql', 'echo 2')
os.environ['PATH'] = '/job:' + os.environ['PATH']
daemon = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', root / 'image/files/sshd-fortis.conf',
                           '-o', 'ListenAddress=127.0.0.1', '-o', 'HostKey=/etc/ssh/ssh_host_ed25519_key'])
try:
    time.sleep(0.3)
    run(issuer, 'reconcile')
    assert Path('/enabled').exists() and Path('complete').exists()
    assert not (etc / 'gateway-ticket').exists()
    ssh = ['ssh', '-T', '-F', '/job/ssh.conf', 'sg-a']
    assert len(json.loads(run(*ssh, 'fortis vpn enrollment'))['fingerprint']) == 64
    assert subprocess.run(ssh + ['fortis vpn enable'], timeout=10).returncode != 0
    assert json.loads(run('ssh', '-T', '-F', '/dev/null', '-oUserKnownHostsFile=/job/known_hosts',
                          '-oStrictHostKeyChecking=yes', '-i', 'certificate', 'alpine@127.0.0.1',
                          'lifecycle'))['state'] == 'offline'
    # Reuse the same authorized forced commands with local consent only.
    for marker in ('gateway-accepted', 'gateway-bound'):
        (etc / marker).unlink()
    Path('/enabled').unlink()
    request = Path('/var/lib/fortis/fortiswire/regional-request')
    request.parent.mkdir(parents=True, exist_ok=True)
    request.touch()
    (etc / 'gateway-request').write_text('127.0.0.1\n')
    for _ in range(2):
        assert 'fingerprint' in json.loads(run(*ssh, 'fortis vpn accept'))
    assert (etc / 'gateway-bound').exists() and not Path('/enabled').exists()
    print('PASS ticketless pinned OpenSSH with local consent and idempotent acceptance')
    Path('known_hosts').write_text('127.0.0.1 ' + Path('receipt.pub').read_text())
    assert subprocess.run(ssh + ['fortis vpn enrollment'], timeout=10, capture_output=True).returncode != 0
    print('PASS first boot, ticket, forced commands, pinned OpenSSH, doas, role separation and changed host refusal')
finally:
    daemon.terminate()
    daemon.wait(timeout=10)
