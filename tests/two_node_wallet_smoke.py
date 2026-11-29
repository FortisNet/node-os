#!/usr/bin/env python3
"""Exercise two real Node OS containers, local TLS and FortisWallet transport."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / 'node' / 'tests'))
from public_price_device_probe import NoRedirect, enroll  # noqa: E402

TOOLS_IMAGE = 'alpine@sha256:71e9b7bae160ba167fa17414401b94cbcdaf3c32feeab9298bd794a2a0614c35'
CATALOG = '/v1/networks'  # Works before and after the versioned route migration.
AUTHORITY = """
import time
from pathlib import Path
from acme_fixture import Authority
from tls_ca import create_certificates

shared = Path('/shared')
tls = shared / 'tls'
tls.mkdir()
ca, cert, key, _ = create_certificates(tls, 'IP:127.0.0.1')
authority = Authority(shared / 'authority', ca, tls / 'ca.key', cert, key, 80)
tls.chmod(0o755)
ca.chmod(0o644)
(shared / 'directory').write_text(authority.url('/dir'))
time.sleep(10 ** 7)
"""


def run(*args, ok=True, timeout=120, input=None):
    result = subprocess.run([str(arg) for arg in args], text=True,
                            capture_output=True, timeout=timeout, input=input)
    if ok is not None and (result.returncode == 0) != ok:
        raise RuntimeError(f'{args[0]} failed: {result.stderr.strip()} {result.stdout.strip()}')
    return result


def until(action, description, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = action()
            if value:
                return value
        except (OSError, TimeoutError):
            pass
        time.sleep(0.25)
    raise RuntimeError(f'Timed out waiting for {description}')


class Host:
    def __init__(self, name, image, scratch):
        self.name = name
        self.image = image
        self.authority = name + '-ca'
        self.volume = name + '-certs'
        self.data = name + '-data'
        self.ca = scratch / (name + '-ca.pem')

    def start(self, public_key, *, memory_limit=None):
        run('docker', 'volume', 'create', self.volume)
        run('docker', 'volume', 'create', self.data)
        run('docker', 'run', '-d', '--name', self.authority,
            '-p', '127.0.0.1::443', '-v', f'{self.volume}:/shared',
            '-v', f'{ROOT}/tests:/tests:ro', '-e', 'PYTHONPATH=/tests',
            TOOLS_IMAGE, 'sh', '-ec',
            'apk add --no-cache python3 openssl >/dev/null; exec python3 -c "$1"',
            'authority', AUTHORITY)
        directory = until(
            lambda: run('docker', 'exec', self.authority, 'cat', '/shared/directory',
                        ok=None).stdout.strip(),
            f'{self.name} local certificate authority',
        )
        run('docker', 'cp', f'{self.authority}:/shared/tls/ca.pem', self.ca)
        port = run('docker', 'port', self.authority, '443/tcp').stdout.strip().split(':')[-1]
        self.url = f'https://127.0.0.1:{int(port)}'
        self.opener = build_opener(ProxyHandler({}), NoRedirect(),
                                   HTTPSHandler(context=ssl.create_default_context(cafile=str(self.ca))))
        run('docker', 'run', '-d', '--name', self.name,
            *(['--memory', memory_limit] if memory_limit else []),
            '--network', f'container:{self.authority}',
            '--cap-add', 'SYS_ADMIN', '--cap-add', 'NET_ADMIN', '--cap-add', 'SYS_PTRACE',
            '--security-opt', 'apparmor=unconfined', '--cgroupns', 'private', '--init',
            '-v', f'{self.data}:/var/lib/fortis', '-v', f'{self.volume}:/shared:ro',
            '-v', f'{public_key}:/usr/share/fortis/release-public.pem:ro',
            '-e', 'FORTIS_NATIVE_BAKED_RELEASE=', '-e', 'FORTIS_NATIVE_AUTO_UPDATE=0',
            '-e', 'FORTIS_NATIVE_REQUIRE_CLOCK=0', '-e', 'FORTIS_HTTPS_IP=127.0.0.1',
            '-e', 'FORTIS_NATIVE_ACME_LOOPBACK=1', '-e', f'FORTIS_NATIVE_ACME_DIRECTORY={directory}',
            '-e', 'FORTIS_NATIVE_TLS_CA=/shared/tls/ca.pem', self.image)
        until(lambda: self.shell(['test', '-s', '/etc/fortis/orchestrator.conf'], ok=None).returncode == 0,
              f'{self.name} configuration')
        self.shell(['sh', '-ec',
                    "sed -i 's/^FORTIS_NATIVE_OBSERVE_SECONDS=.*/FORTIS_NATIVE_OBSERVE_SECONDS=8/; "
                    "s/^FORTIS_NATIVE_MIN_REQUESTS=.*/FORTIS_NATIVE_MIN_REQUESTS=1/' "
                    '/etc/fortis/orchestrator.conf'])
        self.fortis('certificates')
        print(f'{self.name} ready at {self.url}', flush=True)

    def shell(self, args, **kwargs):
        return run('docker', 'exec', '-e', 'FORTIS_NATIVE_WAIT_LOCK=1',
                   self.name, *args, **kwargs)

    def fortis(self, *args, **kwargs):
        return self.shell(['fortis', *args], **kwargs)

    def request(self, path, token=None, *, timeout=2):
        headers = {'Authorization': f'Bearer {token}'} if token else {}
        request = Request(self.url + path, headers=headers)
        try:
            with self.opener.open(request, timeout=timeout) as response:
                return response.status, response.read()
        except HTTPError as error:
            with error:
                return error.code, error.read(1024)

    def token(self):
        # The public lab enables unverified desktop enrollment.
        return enroll(self.opener, self.url, platform='macos', app_version='docker-continuity', timeout=3)

    def configure_readiness(self, token):
        remote = '/var/lib/fortis/state/lab-readiness-token'
        run('docker', 'exec', '-i', '-u', '0:0', self.name, 'sh', '-ec',
            'umask 077; cat > "$1"; chmod 600 "$1"; '
            'printf "FORTIS_NATIVE_READINESS_TOKEN_FILE=%s\\n" "$1" >> "$2"',
            'configure-readiness', remote, '/etc/fortis/orchestrator.conf', input=token + '\n')
        assert self.shell(['stat', '-c', '%a:%u', remote]).stdout.strip() == '600:0'

    def report(self):
        code, body = self.request('/node.json')
        return json.loads(body) if code == 200 else {}

    def active(self, release):
        selected = self.shell(['readlink', '/var/lib/fortis/state/app/current'],
                              ok=None).stdout.strip()
        if selected != f'releases/{release}':
            return False
        return self.request('/healthz')[0] == 200

    def upload(self, release):
        remote = f'/tmp/{release.name}'
        self.shell(['mkdir', '-p', remote])
        run('docker', 'cp', f'{release}/.', f'{self.name}:{remote}')
        return remote

    def stop_candidate(self):
        self.shell(['sh', '-ec', '''
            for proc in /proc/[0-9]*/exe; do
                case "$(readlink "$proc" 2>/dev/null || true)" in
                    */fortis-node)
                        pid=${proc#/proc/}
                        kill -KILL "${pid%/exe}"
                        exit 0
                        ;;
                esac
            done
            exit 1
        '''])

    def cleanup(self):
        run('docker', 'rm', '-f', self.name, self.authority, ok=None)
        run('docker', 'volume', 'rm', self.volume, self.data, ok=None)


def package(scratch, version, template, private_key=None):
    dest = scratch / version
    dest.mkdir()
    shutil.copyfile(template / 'fortis-node', dest / 'fortis-node')
    (dest / 'fortis-node').chmod(0o555)
    fields = (template / 'manifest').read_text().splitlines()
    (dest / 'manifest').write_text('\n'.join(
        f'version={version}' if line.startswith('version=') else line for line in fields
    ) + '\n')
    if private_key is not None:
        run('openssl', 'dgst', '-sha256', '-sign', private_key,
            '-out', dest / 'manifest.sig', dest / 'manifest')
    return dest


@contextmanager
def updating(host, remote):
    with tempfile.TemporaryFile(mode='w+') as log:
        command = ['docker', 'exec', '-e', 'FORTIS_NATIVE_WAIT_LOCK=1',
                   host.name, 'fortis', 'update', remote]
        process = subprocess.Popen(command, stdout=log, stderr=log)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.wait(timeout=80)
            log.seek(0)
            print(log.read().strip(), flush=True)


def install(host, release, *, fail=False):
    remote = host.upload(release)
    with updating(host, remote) as update:
        until(lambda: update.poll() is not None or host.active(release.name),
              f'{release.name} activation')
        if update.poll() is not None:
            raise RuntimeError(f'{release.name} exited before observation')
        token = host.token()
        assert host.request(CATALOG, token)[0] == 200
        if fail:
            host.stop_candidate()
        else:
            while update.poll() is None:
                assert host.request(CATALOG, token)[0] == 200
                time.sleep(0.35)
        status = update.wait(timeout=45)
        assert (status != 0) == fail
    return token


def exercise(args, scratch, primary, standby):
    private_key = scratch / 'signing.pem'
    public_key = scratch / 'release-public.pem'
    run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', private_key)
    private_key.chmod(0o600)
    run('openssl', 'pkey', '-in', private_key, '-pubout', '-out', public_key)
    initial = package(scratch, 'wallet-lab-base', args.baseline, private_key)
    current = package(scratch, 'wallet-lab-current', args.release, private_key)
    candidate = package(scratch, 'wallet-lab-rollback', args.rollback, private_key)
    unsigned = package(scratch, 'wallet-lab-unsigned', args.release)
    private_key.unlink()  # Only the public key and signed packages are needed below.

    primary.start(public_key)
    standby.start(public_key)
    install(primary, initial)
    remote = primary.upload(unsigned)
    primary.fortis('update', remote, ok=False)
    assert primary.active(initial.name)
    (unsigned / 'manifest.sig').write_bytes(b'invalid smoke-test signature')
    result = primary.fortis('update', primary.upload(unsigned), ok=False)
    assert 'signature verification failed' in result.stderr
    assert primary.active(initial.name)
    print('Missing and invalid signatures rejected while the original release stayed active', flush=True)

    before = time.monotonic()
    saved = install(primary, current)
    assert primary.active(current.name)
    until(lambda: (primary.report().get('running') or {}).get('version') == current.name,
          'the updated release in the public report')
    print(f'Signed update accepted in {time.monotonic() - before:.1f}s', flush=True)

    backup = primary.fortis('backup').stdout.split('Backup written: ')[-1].strip()
    assert backup.startswith('/var/lib/fortis/')
    survived = install(primary, candidate, fail=True)
    assert primary.active(current.name)
    assert primary.request(CATALOG, survived)[0] == 200
    print('Candidate stopped during observation. Previous binary served an acknowledged candidate credential.', flush=True)

    install(standby, current)
    restore_dir = scratch / 'backup'
    run('docker', 'cp', f'{primary.name}:{backup}', restore_dir)
    run('docker', 'cp', restore_dir, f'{standby.name}:/tmp/continuity-backup')
    before = time.monotonic()
    standby.fortis('restore', '/tmp/continuity-backup')
    assert standby.active(current.name)
    assert standby.request(CATALOG, saved)[0] == 200
    assert standby.request(CATALOG, survived)[0] == 401
    print(f'Backup restored on the second volume in {time.monotonic() - before:.1f}s. '
          'The pre-backup credential survived and the post-backup credential was absent.', flush=True)

    env = {**os.environ, 'FORTIS_TEST_PRIMARY': primary.url, 'FORTIS_TEST_STANDBY': standby.url,
           'FORTIS_TEST_PRIMARY_CA': str(primary.ca), 'FORTIS_TEST_STANDBY_CA': str(standby.ca),
           'FORTIS_TEST_PRIMARY_CONTAINER': primary.name}
    subprocess.run([args.flutter, 'test', '--no-pub', '--reporter', 'expanded',
                    'test/intelligence_read_failover_test.dart'], cwd=args.wallet,
                   env=env, check=True, timeout=250)
    until(lambda: primary.active(current.name), 'primary recovery after the wallet test')
    assert standby.active(current.name)
    print(f'Two-node wallet smoke passed. Primary {primary.url} · Standby {standby.url}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--rollback', type=Path, required=True)
    parser.add_argument('--wallet', type=Path, required=True)
    parser.add_argument('--flutter', default='flutter')
    parser.add_argument('--keep', action='store_true')
    args = parser.parse_args()
    scratch = Path(tempfile.mkdtemp(prefix='fortis-continuity-')).resolve()
    args.wallet = args.wallet.resolve()
    prefix = f'fortis-wallet-lab-{os.getpid()}'
    primary = Host(prefix + '-a', args.image, scratch)
    standby = Host(prefix + '-b', args.image, scratch)
    print(f'Lab files {scratch}', flush=True)
    try:
        exercise(args, scratch, primary, standby)
    finally:
        if args.keep:
            print(f'Retained {primary.name} and {standby.name} with their volumes and local CAs.', flush=True)
        else:
            primary.cleanup()
            standby.cleanup()
            shutil.rmtree(scratch)


if __name__ == '__main__':
    main()
