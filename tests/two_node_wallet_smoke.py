#!/usr/bin/env python3
"""Exercise two real Node OS containers, local TLS and FortisWallet transport."""

import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
import hashlib
from http.client import HTTPException
import json
import math
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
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

    def start(self, public_key, *, memory_limit=None, environment=None, authority_arguments=()):
        run('docker', 'volume', 'create', self.volume)
        run('docker', 'volume', 'create', self.data)
        run('docker', 'run', '-d', '--name', self.authority,
            *authority_arguments,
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
            '-e', 'FORTIS_NATIVE_RELEASE_STORE=',
            '-e', 'FORTIS_NATIVE_REQUIRE_CLOCK=0', '-e', 'FORTIS_HTTPS_IP=127.0.0.1',
            '-e', 'FORTIS_NATIVE_ACME_LOOPBACK=1', '-e', f'FORTIS_NATIVE_ACME_DIRECTORY={directory}',
            '-e', 'FORTIS_NATIVE_TLS_CA=/shared/tls/ca.pem',
            *(arg for key, value in (environment or {}).items() for arg in ('-e', f'{key}={value}')),
            self.image)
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


def install(host, release, *, fail=False, existing_token=None):
    remote = host.upload(release)
    with updating(host, remote) as update:
        until(lambda: update.poll() is not None or host.active(release.name),
              f'{release.name} activation')
        if update.poll() is not None:
            raise RuntimeError(f'{release.name} exited before observation')
        token = existing_token or host.token()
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


class ReadSampler:
    """Fixed-rate HTTPS reads against one origin or an approved pair."""

    def __init__(self, first, fallback=None):
        self.first = first
        self.fallback = fallback
        self.results = []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.sample)

    @staticmethod
    def read(endpoint):
        host, token = endpoint
        try:
            return host.request('/api/v1/networks/catalog', token, timeout=.45)[0]
        except (OSError, HTTPException):
            return 'transport_error'

    def sample(self):
        while not self.stop.is_set():
            started = time.monotonic()
            code = self.read(self.first)
            tried_fallback = self.fallback is not None and code in (502, 503, 504, 'transport_error')
            if tried_fallback:
                code = self.read(self.fallback)
            self.results.append((started, time.monotonic(), code, tried_fallback))
            self.stop.wait(max(0, .25 - (time.monotonic() - started)))

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=3)
        if self.thread.is_alive():
            raise RuntimeError('Read sampler did not stop')

    def summarize(self, begin, end):
        success = [finished for _, finished, code, _ in self.results if code == 200]
        before = [finished for finished in success if finished <= begin]
        after = [finished for finished in success if finished >= end]
        if not before or not after:
            raise RuntimeError('Missing successful read before or after handover')
        surrounding = [before[-1], *(finished for finished in success if begin < finished < end), after[0]]
        in_window = [item for item in self.results if item[0] < end and item[1] > begin]
        durations = sorted((finish - start) * 1000 for start, finish, code, _ in in_window if code == 200)
        return {
            'attempts': len(in_window),
            'statuses': dict(Counter(str(code) for _, _, code, _ in in_window)),
            'fallback_attempts': sum(fallback for _, _, _, fallback in in_window),
            'p99_success_ms': round(durations[math.ceil(len(durations) * .99) - 1], 2) if durations else None,
            'longest_success_gap_ms': round(max(right - left for left, right in zip(surrounding, surrounding[1:])) * 1000, 2),
        }


def exercise_handover(primary, primary_token, standby, standby_token, release, *, fail=False):
    primary_endpoint = (primary, primary_token)
    standby_endpoint = (standby, standby_token)
    with ExitStack() as stack:
        samplers = {name: stack.enter_context(ReadSampler(origin, fallback)) for name, origin, fallback in (
            ('primary', primary_endpoint, None),
            ('standby', standby_endpoint, None),
            ('synthetic_read_with_fallback', primary_endpoint, standby_endpoint),
        )}
        until(lambda: all(any(item[2] == 200 for item in sampler.results) for sampler in samplers.values()),
              'authenticated traffic before the handover', seconds=8)
        begin = time.monotonic()
        token = install(primary, release, fail=fail, existing_token=None if fail else primary_token)
        end = time.monotonic()
        until(lambda: all(any(item[0] >= end and item[2] == 200 for item in sampler.results)
                          for sampler in samplers.values()), 'authenticated traffic after the handover', seconds=8)
    results = {name: sampler.summarize(begin, end) for name, sampler in samplers.items()}
    for name in ('standby', 'synthetic_read_with_fallback'):
        assert results[name]['attempts'] and set(results[name]['statuses']) == {'200'}, (name, results[name])
    result = {'operation_ms': round((end - begin) * 1000, 2), 'reads': results}
    print(f'{"Rollback" if fail else "Signed update"} measurements: {json.dumps(result)}', flush=True)
    return token, result


def evidence(args):
    image = json.loads(run('docker', 'image', 'inspect', args.image).stdout)[0]
    labels = image['Config'].get('Labels') or {}
    node_os = labels.get('io.fortisnet.image.commit')
    if args.node_os_revision and (node_os != args.node_os_revision or labels.get('io.fortisnet.image.modified') != 'no'):
        raise RuntimeError('Node OS image does not identify the requested clean source snapshot')
    artifacts = {}
    for name in ('baseline', 'release', 'rollback'):
        artifact = getattr(args, name)
        fields = dict(line.split('=', 1) for line in (artifact / 'manifest').read_text().splitlines())
        checksum = hashlib.sha256()
        with (artifact / 'fortis-node').open('rb') as executable:
            for chunk in iter(lambda: executable.read(64 * 1024), b''):
                checksum.update(chunk)
        digest = checksum.hexdigest()
        if digest != fields.get('sha256'):
            raise RuntimeError(f'{name} executable differs from its manifest')
        commit = fields.get('source_commit')
        if args.node_os_revision and not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', commit or ''):
            raise RuntimeError(f'{name} is missing a pinned source revision')
        artifacts[name] = {'source_commit': commit, 'sha256': digest,
                           'host_interface': int(fields.get('host_interface', '1'))}
    if len({artifact['sha256'] for artifact in artifacts.values()}) != len(artifacts):
        raise RuntimeError('Use separate baseline, update and rollback-candidate executables')
    return {'node_os': {'source_commit': node_os, 'image_id': image['Id'],
                        'modified': labels.get('io.fortisnet.image.modified')},
            'node_artifacts': artifacts, 'wallet_commit': run('git', '-C', args.wallet, 'rev-parse', 'HEAD').stdout.strip(),
            'test_harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def exercise(args, scratch, primary, standby, report):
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
    saved = install(primary, initial)
    standby_token = install(standby, initial)
    if report['node_artifacts']['release']['host_interface'] >= 2:
        primary.configure_readiness(saved)
    remote = primary.upload(unsigned)
    primary.fortis('update', remote, ok=False)
    assert primary.active(initial.name)
    (unsigned / 'manifest.sig').write_bytes(b'invalid smoke-test signature')
    result = primary.fortis('update', primary.upload(unsigned), ok=False)
    assert 'signature verification failed' in result.stderr
    assert primary.active(initial.name)
    report['missing_and_invalid_signatures_rejected'] = True
    print('Missing and invalid signatures rejected while the original release stayed active', flush=True)

    _, report['update'] = exercise_handover(primary, saved, standby, standby_token, current)
    assert primary.active(current.name)
    until(lambda: (primary.report().get('running') or {}).get('version') == current.name,
          'the updated release in the public report')
    assert primary.request(CATALOG, saved)[0] == 200
    report['original_credential_survived_update'] = True

    backup = primary.fortis('backup').stdout.split('Backup written: ')[-1].strip()
    assert backup.startswith('/var/lib/fortis/')
    survived, report['rollback'] = exercise_handover(primary, saved, standby, standby_token, candidate, fail=True)
    assert primary.active(current.name)
    assert primary.request(CATALOG, survived)[0] == 200
    report['candidate_acknowledged_write_survived_rollback'] = True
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
    report['backup_restored'] = True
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
    report['flutter_failover'] = True
    print(f'Two-node wallet smoke passed. Primary {primary.url} · Standby {standby.url}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--rollback', type=Path, required=True)
    parser.add_argument('--wallet', type=Path, required=True)
    parser.add_argument('--flutter', default='flutter')
    parser.add_argument('--node-os-revision', help='Require this clean source revision on the image and pinned node manifests')
    parser.add_argument('--report', type=Path, help='Write non-secret provenance and measurements as JSON')
    parser.add_argument('--keep', action='store_true')
    args = parser.parse_args()
    args.wallet = args.wallet.resolve()
    report = evidence(args)
    report['passed'] = False
    scratch = Path(tempfile.mkdtemp(prefix='fortis-continuity-')).resolve()
    prefix = f'fortis-wallet-lab-{os.getpid()}'
    primary = Host(prefix + '-a', args.image, scratch)
    standby = Host(prefix + '-b', args.image, scratch)
    print(f'Lab files {scratch}', flush=True)
    try:
        exercise(args, scratch, primary, standby, report)
        report['passed'] = True
    finally:
        try:
            if args.report:
                args.report.parent.mkdir(parents=True, exist_ok=True)
                args.report.write_text(json.dumps(report, indent=2) + '\n')
        finally:
            if args.keep:
                print(f'Retained {primary.name} and {standby.name} with their volumes and local CAs.', flush=True)
            else:
                primary.cleanup()
                standby.cleanup()
                shutil.rmtree(scratch)


if __name__ == '__main__':
    main()
