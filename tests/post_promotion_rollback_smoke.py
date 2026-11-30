#!/usr/bin/env python3
"""Install from a signed local store, then exercise late rollback on real Node OS."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from two_node_wallet_smoke import CATALOG, Host, ROOT, install, package, run, until

sys.path.insert(0, str(ROOT / 'tools'))
from publish_release import publish  # noqa: E402

STORE = """
import json
import time
from pathlib import Path
from store_fixture import Store

store = Store(Path('/tmp/lab-store'), Path('/shared/tls/server.pem'), Path('/shared/tls/server.key'))
Path('/tmp/lab-store-url').write_text(store.url)
while True:
    output = Path('/tmp/lab-store-requests.new')
    output.write_text(json.dumps(store.requests))
    output.replace('/tmp/lab-store-requests')
    time.sleep(0.1)
"""
STATE = '/var/lib/fortis/state'
CONFIG = '/etc/fortis/orchestrator.conf'


def worker(host):
    return host.shell(['sh', '-ec', '''
        for exe in /proc/[0-9]*/exe; do
            case "$(readlink "$exe" 2>/dev/null || true)" in
                */fortis-node) pid=${exe#/proc/}; printf '%s\n' "${pid%/exe}"; exit 0 ;;
            esac
        done
    ''']).stdout.strip()


def store_requests(host):
    data = run('docker', 'exec', host.authority, 'cat', '/tmp/lab-store-requests').stdout
    return [path for path, _ in json.loads(data)]


def test_rollback(args, scratch, host, report):
    private = scratch / 'signing.pem'
    public = scratch / 'public.pem'
    run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', private)
    private.chmod(0o600)
    run('openssl', 'pkey', '-in', private, '-pubout', '-out', public)
    baseline = package(scratch, 'rollback-lab-baseline', args.baseline, private)
    candidate = package(scratch, 'rollback-lab-candidate', args.candidate, private)
    manifest = (candidate / 'manifest').read_bytes()
    candidate_hash = dict(line.split('=', 1) for line in manifest.decode().splitlines())['sha256']
    old_hash = dict(line.split('=', 1) for line in (baseline / 'manifest').read_text().splitlines())['sha256']
    assert old_hash != candidate_hash, 'Use two different node executables'
    manifest_hash = hashlib.sha256(manifest).hexdigest()
    store = scratch / 'store'
    publish(store, baseline, private)
    publish(store, candidate, private)
    private.unlink()

    host.start(public)
    original = install(host, baseline)
    host.configure_readiness(original)
    assert host.fortis('cache', 'status').stdout.startswith('on (3 s TTL;')
    host.fortis('cache', 'off')
    assert host.fortis('cache', 'status').stdout.startswith('off (3 s TTL;')
    host.fortis('cache', 'on')
    assert host.fortis('cache', 'status').stdout.startswith('on (3 s TTL;')
    report['cache_preference'] = True

    run('docker', 'cp', store, f'{host.authority}:/tmp/lab-store')
    run('docker', 'exec', '-d', host.authority, 'python3', '-c', STORE)
    url = until(lambda: run('docker', 'exec', host.authority, 'cat', '/tmp/lab-store-url',
                            ok=None).stdout.strip(), 'signed test store')
    host.shell(['sh', '-ec', '''
        sed -i '/^FORTIS_NATIVE_RELEASE_STORE=/d; /^FORTIS_NATIVE_RELEASE_STORE_LOOPBACK=/d;
                /^FORTIS_NATIVE_UPDATE_DELAY_SECONDS=/d; /^FORTIS_NATIVE_UPDATE_CHECK_SECONDS=/d' "$1"
        printf 'FORTIS_NATIVE_RELEASE_STORE=%s\nFORTIS_NATIVE_RELEASE_STORE_LOOPBACK=1\n' "$2" >> "$1"
        printf 'FORTIS_NATIVE_UPDATE_DELAY_SECONDS=0\nFORTIS_NATIVE_UPDATE_CHECK_SECONDS=30\n' >> "$1"
    ''', 'configure-release-store', CONFIG, url])
    host.fortis('auto-update', 'on')

    def current():
        return host.request('/releasesz', timeout=0.8)

    def accepted():
        # Feed real requests into observation, including while it is running.
        host.request(CATALOG, original, timeout=0.8)
        status, payload = current()
        if status == 200:
            release = json.loads(payload).get('current') or {}
            return release.get('sha256') == candidate_hash and release.get('outcome') == 'accepted'
        return False

    until(accepted, 'automatic promotion after initial observation', seconds=90)
    credential = host.token()
    assert host.request(CATALOG, credential)[0] == 200
    report['initial_observation_passed'] = True
    print('The signed candidate passed observation and issued a working credential.', flush=True)

    pids = []
    for number in range(1, 4):
        pid = worker(host)
        assert pid and pid not in pids, 'Wait for a distinct worker before injecting the next crash'
        pids.append(pid)
        host.shell(['kill', '-KILL', pid])
        print(f'Injected unexpected exit {number} (PID {pid}).', flush=True)
        if number < 3:
            until(lambda: worker(host) != pid and host.active(candidate.name) and
                  host.request(CATALOG, credential, timeout=0.8)[0] == 200,
                  f'candidate restart after crash {number}', seconds=18)

    def restored():
        status, payload = current()
        if status != 200:
            return False
        active = json.loads(payload).get('current') or {}
        return (active.get('sha256') == old_hash and active.get('reason') == 'rollback' and
                active.get('outcome') == 'recovered' and
                host.shell(['test', '!', '-e', f'{STATE}/pending'], ok=None).returncode == 0)

    until(restored, 'automatic return to the verified baseline', seconds=30)
    assert host.request(CATALOG, credential)[0] == 200
    assert host.request(CATALOG, original)[0] == 200
    assert host.shell(['cat', f'{STATE}/quarantine/{candidate_hash}']).stdout.strip() == 'post-promotion-crash-loop'
    assert host.shell(['cat', f'{STATE}/update-failed/{manifest_hash}']).stdout.strip() == candidate.name
    assert host.shell(['test', '!', '-e', f'{STATE}/pending']).returncode == 0
    until(lambda: any(row.get('version') == candidate.name and row.get('result') == 'rolled-back' and
                      row.get('reason') == 'post-promotion-crash-loop'
                      for row in host.report().get('history', [])), 'the rollback reason in dashboard history')
    report['crashed_pids'] = pids
    report['previous_release_restored'] = True
    report['acknowledged_write_preserved'] = True
    print('The baseline is serving both credentials. The failed artifact is quarantined.', flush=True)

    attempts = store_requests(host)
    assert any(f'/releases/{candidate.name}/fortis-node' in path for path in attempts), attempts
    index_requests = sum(path.endswith('/index') for path in attempts)
    package_requests = sum(f'/releases/{candidate.name}/' in path for path in attempts)
    host.fortis('auto-update', 'off')
    host.fortis('auto-update', 'on')

    def skipped():
        latest = store_requests(host)
        if sum(path.endswith('/index') for path in latest) <= index_requests:
            return False
        update = host.report().get('update') or {}
        if update.get('state') != 'idle' or 'nothing newer' not in update.get('message', ''):
            return False
        assert sum(f'/releases/{candidate.name}/' in path for path in latest) == package_requests
        return True

    until(skipped, 'fresh signed release index checked without re-downloading candidate', seconds=30)
    assert host.active(baseline.name)
    report['failed_release_skipped_on_next_signed_index'] = True
    report['artifact_digests'] = {'baseline': old_hash, 'failed_candidate': candidate_hash,
                                  'failed_manifest': manifest_hash}
    print('The next signed release check skipped the failed candidate.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--baseline', required=True, type=Path)
    parser.add_argument('--candidate', required=True, type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    report = {'image_id': run('docker', 'image', 'inspect', '--format', '{{.Id}}', args.image).stdout.strip(),
              'passed': False}
    with tempfile.TemporaryDirectory(prefix='fortis-post-promotion-') as directory:
        scratch = Path(directory).resolve()
        host = Host(f'fortis-post-promotion-{os.getpid()}', args.image, scratch)
        try:
            test_rollback(args, scratch, host, report)
            report['passed'] = True
        finally:
            try:
                if args.report:
                    args.report.parent.mkdir(parents=True, exist_ok=True)
                    args.report.write_text(json.dumps(report, indent=2) + '\n')
            finally:
                if not report['passed']:
                    print(run('docker', 'logs', '--tail', '22', host.name, ok=None).stderr, file=sys.stderr)
                host.cleanup()


if __name__ == '__main__':
    main()
