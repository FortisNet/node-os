#!/usr/bin/env python3
"""Exercise Node OS's maintenance cache over verified HTTPS in real Docker."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request

from two_node_wallet_smoke import CATALOG, Host, install, package, run, until

FEATURES = '/node-features.json'
PID_FILE = '/tmp/cache-lab-update.pid'


def request(host, path=FEATURES, headers=None, method='GET'):
    # Docker publishes 443 on a random local port. Send the configured
    # authority on the wire, as a client on the real HTTPS port would.
    data = b'{}' if method == 'POST' else None
    query = Request(host.url + path, data=data, method=method, headers={'Host': '127.0.0.1', **(headers or {})})
    try:
        reply = host.opener.open(query, timeout=0.45)
    except HTTPError as error:
        reply = error
    with reply:
        return reply.status, reply.headers, reply.read()


@contextmanager
def update(host, release):
    remote = host.upload(release)
    host.shell(['sh', '-c', 'test ! -e "$1" || unlink "$1"', 'cleanup', PID_FILE])
    with tempfile.TemporaryFile(mode='w+') as log:
        command = ['docker', 'exec', '-e', 'FORTIS_NATIVE_WAIT_LOCK=1', host.name, 'sh', '-ec',
                   'echo "$$" > "$1"; exec fortis update "$2"', 'cache-lab-update', PID_FILE, remote]
        process = subprocess.Popen(command, stdout=log, stderr=log)
        try:
            yield process
        finally:
            if process.poll() is None:
                host.shell(['sh', '-c', 'kill -CONT "$(cat "$1")" || true', 'resume', PID_FILE], ok=None)
                process.wait(timeout=80)
            log.seek(0)
            print(log.read().strip(), flush=True)


def signal_update(host, name):
    host.shell(['sh', '-ec', 'kill "$1" "$(cat "$2")"', 'signal-controller', name, PID_FILE])


def cache_stats(host):
    return {key: int(value) for part in host.fortis('cache', 'stats').stdout.split()
            for key, value in [part.split('=', 1)]}


def active_budget(host):
    limits = cache_stats(host)
    assert 0 < limits['memory_limit_bytes'] <= limits['available_bytes'] // 2, limits
    actual = host.shell(['cat', '/sys/fs/cgroup/fortis/fortis-node-cache/memory.max']).stdout
    assert int(actual) == limits['memory_limit_bytes'], (actual, limits)
    return {key: limits[key] for key in ('memory_limit_bytes', 'available_bytes', 'connection_limit')}


def wait_hit(host, label, process):
    deadline = time.monotonic() + 35
    while process.poll() is None and time.monotonic() < deadline:
        try:
            result = request(host)
            if result[0] == 200 and result[1].get('X-Fortis-Cache') == 'HIT':
                return result
        except OSError:
            pass
        time.sleep(0.015)
    raise AssertionError(f'No cache hit during {label}')


def check_lab(args, host, scratch, report):
    private, public = scratch / 'private.pem', scratch / 'public.pem'
    run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', private)
    run('openssl', 'pkey', '-in', private, '-pubout', '-out', public)
    baseline = package(scratch, 'cache-lab-baseline', args.baseline, private)
    candidate = package(scratch, 'cache-lab-candidate', args.candidate, private)
    fail = package(scratch, 'cache-lab-failing', args.rollback_candidate, private)
    private.unlink()

    host.start(public, memory_limit='256m')
    token = install(host, baseline)
    host.configure_readiness(token)
    cli = host.fortis('cache', 'status').stdout
    assert cli.startswith('on (3 s TTL; default on; 100 MB ceiling;')
    assert 'Next maintenance HTTPS budget:' in cli
    facts = host.report()
    cache = facts['host']['maintenanceCache']
    assert cache['enabled'] and cache['defaultEnabled'] and cache['ttlSeconds'] == 3
    assert cache['maxBytes'] == 100_000_000 and cache['entryMaxBytes'] == 65_536
    assert cache['maxHttpsConnections'] == 10240 and host.fortis('cache', 'connections').stdout.strip() == '10240'
    assert 64 < cache['effectiveHttpsConnections'] < 10240
    assert 0 < cache['responderMemoryLimitBytes'] <= cache['availableMemoryBytes'] // 2 < 128 * 1024 * 1024
    assert facts['machine']['memoryUsedBytes'] > 0 and facts['machine']['memoryUsedScope'] == 'node-os-container'
    assert b'Max HTTPS connections (maintenance) 10240' in request(host, '/')[2]
    assert b'Maintenance HTTPS budget' in request(host, '/')[2]
    assert host.fortis('cache', 'connections', '10241', ok=False).returncode != 0
    assert host.fortis('cache', 'connections', '64').stdout.strip() == '64'
    assert host.report()['host']['maintenanceCache']['maxHttpsConnections'] == 64
    assert b'Max HTTPS connections (maintenance) 64' in request(host, '/')[2]
    report['connection_default_and_override'] = True
    report['memory_displayed'] = True
    status, headers, original = request(host)
    assert status == 200 and headers.get('Cache-Control', '').startswith('public, max-age=')
    assert headers.get('X-Fortis-Cache') is None

    with update(host, candidate) as process:
        _, headers, body = wait_hit(host, 'signed update', process)
        assert body == original and 0 <= int(headers['Age']) < 3 and headers['Cache-Control'] == 'no-store'
        signal_update(host, '-STOP')
        try:
            assert request(host)[1].get('X-Fortis-Cache') == 'HIT'
            assert cache_stats(host)['responder_bytes'] == len(original)
            report['configured_responder_budget'] = active_budget(host)
            assert report['configured_responder_budget']['connection_limit'] == 64
            bypasses = [
                ('authorization', FEATURES, {'Authorization': f'Bearer {token}'}, 'GET'),
                ('no_cache', FEATURES, {'Cache-Control': 'no-cache'}, 'GET'),
                ('no_store', FEATURES, {'Cache-Control': 'no-store'}, 'GET'),
                ('pragma', FEATURES, {'Pragma': 'no-cache'}, 'GET'),
                ('cookie', FEATURES, {'Cookie': 'session=test'}, 'GET'),
                ('query', FEATURES + '?x=1', {}, 'GET'),
                ('other_authority', FEATURES, {'Host': 'unrelated.invalid'}, 'GET'),
                ('ai_conversation', '/api/v1/ai/conversations', {}, 'POST'),
                ('health_probe', '/healthz', {}, 'GET'),
            ]
            for label, path, headers, method in bypasses:
                status, returned, _ = request(host, path, headers, method)
                assert status == 503 and returned.get('X-Fortis-Cache') is None, (label, status, returned)
                assert returned['Retry-After'] == '1'
                report[label + '_bypassed'] = True
            assert request(host)[1].get('X-Fortis-Cache') == 'HIT', 'bypass checks must finish while the entry is fresh'
            report['fresh_update_hit'] = True
            print('Fresh update hit matched the live public response. Auth, no-cache, AI and other requests bypassed.', flush=True)
            time.sleep(3.1)
            status, headers, _ = request(host)
            assert status == 503 and headers.get('X-Fortis-Cache') is None and headers['Retry-After'] == '1'
            port = int(host.url.rsplit(':', 1)[1])
            tls = ssl.create_default_context(cafile=str(host.ca))
            tls.minimum_version = tls.maximum_version = ssl.TLSVersion.TLSv1_2
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=2) as raw:
                    with tls.wrap_socket(raw, server_hostname='127.0.0.1'):
                        raise AssertionError('Maintenance HTTPS accepted TLS 1.2')
            except ssl.SSLError as error:
                assert error.reason == 'TLSV1_ALERT_PROTOCOL_VERSION', error
            tls.maximum_version = tls.minimum_version = ssl.TLSVersion.TLSv1_3
            with socket.create_connection(('127.0.0.1', port), timeout=2) as raw:
                with tls.wrap_socket(raw, server_hostname='127.0.0.1') as secure:
                    assert secure.version() == 'TLSv1.3'
            report['maintenance_tls13_only'] = True
            report['expired_entry_bypassed'] = True
            expired = cache_stats(host)
            assert expired['seed_bytes'] == expired['responder_bytes'] == 0, expired
            assert expired['seed_expirations'] >= 1 and expired['response_expirations'] >= 1, expired
            assert expired['hits'] >= 2 and expired['misses'] >= 1 and expired['bypasses'] >= len(bypasses), expired
            report['automatic_cleanup_released_both_payloads'] = True
            connections = []
            try:
                for _ in range(80):
                    connections.append(socket.create_connection(('127.0.0.1', port), timeout=0.3))
                peak = until(lambda: cache_stats(host)['peak_connections'] >= 64, '64 accepted HTTPS sockets')
                assert peak is True and cache_stats(host)['peak_connections'] == 64
                report['tested_active_connection_ceiling'] = 64
            finally:
                for connection in connections:
                    connection.close()
            print('The same public GET missed after the three-second deadline.', flush=True)
        finally:
            signal_update(host, '-CONT')
        while process.poll() is None:
            try:
                host.request(CATALOG, token, timeout=0.45)
            except OSError:
                pass
            time.sleep(0.15)
        assert process.returncode == 0
    assert request(host)[1].get('X-Fortis-Cache') is None
    assert host.request(CATALOG, token)[0] == 200
    assert host.fortis('cache', 'connections', '10240').stdout.strip() == '10240'

    with update(host, fail) as process:
        until(lambda: process.poll() is None and host.active(fail.name), 'failing candidate to serve')
        status, _, candidate_response = request(host)
        assert status == 200
        credential = host.token()
        # Kill after the live observation loop has captured a fresh copy.
        until(lambda: cache_stats(host)['seed_remaining_ms'] >= 1800,
              'fresh cache seed from the live candidate', seconds=5)
        # The keeper handles an unexpected exit independently. Hold the
        # controller so the recovered node cannot take the socket before
        # the test reads the responder's actual cgroup settings.
        signal_update(host, '-STOP')
        try:
            host.stop_candidate()
            _, headers, body = wait_hit(host, 'rollback handover', process)
            assert body == candidate_response and 0 <= int(headers['Age']) < 3
            report['dynamic_responder_budget'] = active_budget(host)
            assert 64 < report['dynamic_responder_budget']['connection_limit'] < 10240
        finally:
            signal_update(host, '-CONT')
        report['fresh_rollback_hit'] = True
        print('Fresh rollback hit matched the failed candidate’s last live public response.', flush=True)
        assert process.wait(timeout=45) != 0
    assert host.active(candidate.name)
    assert host.request(CATALOG, credential)[0] == 200 and request(host)[1].get('X-Fortis-Cache') is None

    host.fortis('cache', 'off')
    assert host.fortis('cache', 'status').stdout.startswith('off (3 s TTL;')
    assert host.report()['host']['maintenanceCache']['enabled'] is False
    published = host.report()['host']['maintenanceCache']
    assert published['requests'] == published['hits'] + published['misses'] + published['bypasses']
    assert published['responseExpirations'] >= 1 and published['peakHttpsConnections'] >= 64
    assert b'Cache requests' in request(host, '/')[2] and b'Memory in use' in request(host, '/')[2]
    before = cache_stats(host)['purges']
    host.fortis('cache', 'purge')
    assert cache_stats(host)['purges'] == before + 1
    report['manual_purge_and_published_counters'] = True
    report['preference_off'] = True
    with update(host, baseline) as process:
        deadline = time.monotonic() + 45
        while process.poll() is None and time.monotonic() < deadline:
            try:
                _, headers, _ = request(host)
                assert headers.get('X-Fortis-Cache') is None
                host.request(CATALOG, token, timeout=0.25)
            except OSError:
                pass
            time.sleep(0.025)
        assert process.poll() == 0
    assert host.active(baseline.name)
    report['disabled_update_no_hits'] = True
    events = dict(line.split() for line in host.shell(['cat', '/sys/fs/cgroup/memory.events']).stdout.splitlines())
    assert events['oom_kill'] == '0', events
    report['container_oom_kills'] = int(events['oom_kill'])
    print('With the cache off, the signed update completed without any cache hits.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--rollback-candidate', type=Path, required=True)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    report = {'passed': False, 'image': run('docker', 'image', 'inspect', '--format', '{{.Id}}', args.image).stdout.strip()}
    with tempfile.TemporaryDirectory(prefix='fortis-https-cache-') as directory:
        scratch = Path(directory).resolve()
        host = Host(f'fortis-https-cache-{os.getpid()}', args.image, scratch)
        try:
            check_lab(args, host, scratch, report)
            report['passed'] = True
        finally:
            try:
                if not report['passed']:
                    log = host.shell(['tail', '-20', '/var/lib/fortis/state/log/cache.log'], ok=None)
                    print(log.stdout or log.stderr, flush=True)
                if args.report:
                    args.report.parent.mkdir(parents=True, exist_ok=True)
                    args.report.write_text(json.dumps(report, indent=2) + '\n')
            finally:
                host.cleanup()


if __name__ == '__main__':
    main()
