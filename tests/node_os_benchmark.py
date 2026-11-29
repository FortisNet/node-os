#!/usr/bin/env python3
"""Local Linux fixture for HTTPS traffic, signed updates and release verification."""
import argparse
from collections import Counter
import concurrent.futures
from contextlib import closing, contextmanager
import http.client
import json
import math
import os
from pathlib import Path
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import build_opener, HTTPSHandler, ProxyHandler

from native_update_test import CRUN, NativeUpdateTest, ROOT


# The real keeper passes sockets and waits for a real node child. Translate
# fixture mount paths on exec instead of requiring a privileged OCI runtime.
EXEC_NODE = """
if not preflight and not page:
 for key,target in {'FORTIS_KV_DIR':'/data','FORTIS_HTTPS_CERT_DIR':'/certificates',
                    'FORTIS_ACME_CHALLENGE_DIR':'/acme','FORTIS_RELEASE_STATUS_DIR':'/deployment',
                    'FORTIS_CA_BUNDLE_PATH':'/etc/ssl/certs/ca-certificates.crt'}.items():
  env[key]=str(mounted(target))
 for fd in range(3,3+count):os.set_inheritable(fd,True)
 binary=os.environ['FORTIS_BENCH_NODE']
 os.execve(binary,[binary,'8080'],env)
"""


@contextmanager
def fixture(controller, node=None):
    instance = NativeUpdateTest()
    instance.setUp()
    instance.environment['FORTIS_NATIVE_CONTROLLER'] = str(controller)
    try:
        if node:
            instance.direct_https(domain='')
            with instance.config.open('a') as config:
                config.write('FORTIS_NATIVE_HEALTH_ATTEMPTS=20\n')
            instance.environment['FORTIS_BENCH_NODE'] = str(node)
            (instance.path / 'tools/crun').write_text(CRUN.replace('inside={', EXEC_NODE + '\ninside={', 1))
        yield instance
    finally:
        instance.doCleanups()


def describe(samples):
    ordered = sorted(samples)
    if not ordered:
        return {'count': 0}
    return {'count': len(ordered), 'p50_ms': round(statistics.median(ordered), 3),
            **{f'p{p}_ms': round(ordered[math.ceil(p * len(ordered) / 100) - 1], 3) for p in (95, 99)}}


def listen_counters():
    lines = [line.split()[1:] for line in Path('/proc/net/netstat').read_text().splitlines()
             if line.startswith('TcpExt:')]
    return dict(zip(lines[0], map(int, lines[1])))


def action_command(instance, action, package):
    return [str(ROOT / 'image/files/manage-native-node.sh'), str(instance.config), action, str(package)]


# Linux wait4 can include the launcher's resident pages before exec. Use a
# fresh, small launcher so the fixture's large package buffer cannot skew RSS.
MEASURE = """
import json, os, subprocess, sys, tempfile, time
with tempfile.TemporaryFile() as output:
    started = time.perf_counter()
    process = subprocess.Popen(sys.argv[1:], stdout=output, stderr=output)
    _, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    elapsed = (time.perf_counter() - started) * 1000
    if process.returncode:
        output.seek(0)
        sys.exit(output.read().decode(errors='replace'))
print(json.dumps({'wall_ms': round(elapsed, 2), 'peak_rss_mib': round(usage.ru_maxrss / 1024, 2),
                  'cpu_ms': round((usage.ru_utime + usage.ru_stime) * 1000, 2),
                  'filesystem_output_blocks': usage.ru_oublock}))
"""


def timed_action(instance, package):
    command = action_command(instance, 'update', package)
    timed = subprocess.run([sys.executable, '-c', MEASURE, *command], env=instance.environment,
                           capture_output=True, text=True, timeout=360)
    assert timed.returncode == 0, timed.stderr
    return json.loads(timed.stdout)


def verification(controller, sizes):
    results = []
    with fixture(controller) as instance:
        for size in sizes:
            package = instance.package(f'verify-{size}', padding=size * 1024 * 1024 - 256)
            instance.run_action('update', package)
            # Updating to the selected release verifies the input and the
            # installed copy before returning, without stopping the worker.
            samples = [timed_action(instance, package) for _ in range(3)]
            results.append({'binary_mib': size,
                            'wall_ms_median': statistics.median(s['wall_ms'] for s in samples),
                            'controller_cpu_ms_median': statistics.median(s['cpu_ms'] for s in samples),
                            'controller_peak_rss_mib': max(s['peak_rss_mib'] for s in samples)})
    return results


def update_phase_times(instance, version):
    phases = {}
    for event in sorted((instance.root / 'deployment/events').glob('*/*.event'),
                        key=lambda p: int(p.stem)):
        fields = event.read_text().splitlines()[0].split('\t')
        if fields[9] == version:
            phases.setdefault(fields[12], int(fields[23]))
    backing_up, selecting = phases['backing-up'], phases['selecting']
    return {'stop_phase_ms': backing_up - phases['draining'],
            'backup_phase_ms': selecting - backing_up,
            'select_to_traffic_enabled_ms': phases['observing'] - selecting}


def traffic_and_updates(controller, node, node_tests, requests, sizes):
    sys.path.insert(0, str(node_tests))
    from public_price_device_probe import enroll

    with fixture(controller, node) as instance:
        instance.run_action('update', instance.release)
        context = ssl.create_default_context(cafile=str(instance.path / 'tls/ca.pem'))
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        base = f'https://127.0.0.1:{instance.ports[0]}'

        def credential():
            return enroll(opener, base, app_version='node-os-benchmark')

        def connection():
            return http.client.HTTPSConnection('127.0.0.1', instance.ports[0], timeout=.75, context=context)

        def measure(client, token):
            started = time.perf_counter()
            client.request('GET', '/api/v1/networks/catalog', headers={
                'Authorization': f'Bearer {token}', 'Accept': 'application/protobuf'})
            response = client.getresponse()
            response.read()
            return response.status, (time.perf_counter() - started) * 1000

        def http_sample(outcomes):
            return {**describe([latency for status, latency in outcomes if status == 200]),
                    'statuses': dict(Counter(status for status, _ in outcomes))}

        tcp_before = listen_counters()
        warm_token, reconnect_token, update_token = credential(), credential(), credential()
        warm = []
        while len(warm) < requests:
            with closing(connection()) as client:
                status, _ = measure(client, warm_token)
                assert status in (200, 429), status
                warm.extend(measure(client, warm_token) for _ in range(min(80, requests - len(warm))))
        steady = http_sample(warm)

        def reconnect(_):
            with closing(connection()) as client:
                return measure(client, reconnect_token)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            reconnects = http_sample(list(pool.map(reconnect, range(32))))

        updates = []
        for size in sizes:
            data = instance.database / 'benchmark-payload'
            with data.open('wb') as stream:
                block = os.urandom(1024 * 1024)
                for _ in range(size):
                    stream.write(block)
            version = f'backup-{size}'
            package = instance.package(version)
            outcomes = []
            done = threading.Event()

            def probe():
                client = connection()
                try:
                    while not done.is_set():
                        started = time.monotonic()
                        try:
                            status, latency = measure(client, update_token)
                            outcomes.append((started, status, latency))
                            if status != 200:
                                client.close()
                                client = connection()
                        except (OSError, http.client.HTTPException):
                            outcomes.append((started, None, None))
                            client.close()
                            client = connection()
                        done.wait(.025)
                finally:
                    client.close()

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as probes:
                future = probes.submit(probe)
                try:
                    time.sleep(.15)
                    resource_use = timed_action(instance, package)
                    time.sleep(.15)
                finally:
                    done.set()
                future.result()
            with closing(connection()) as client:
                assert measure(client, update_token)[0] == 200, 'pre-update credential did not survive the update'
            misses = [when for when, status, _ in outcomes if status != 200]
            updates.append({'fixture_data_mib': size, 'controller': resource_use,
                            'pre_update_credential_preserved': True,
                            **update_phase_times(instance, version), 'failed_read_probes': len(misses),
                            'http_error_statuses': [status for _, status, _ in outcomes if status not in (None, 200)],
                            'failed_probe_span_ms': round(1000 * (max(misses) - min(misses)), 2) if misses else 0,
                            'successful_reads': describe([latency for _, status, latency in outcomes if status == 200])})
        tcp_after = listen_counters()
        return {'warm_https': steady, 'reconnect_https': reconnects, 'updates': updates,
                'tcp_counter_deltas': {key: tcp_after[key] - tcp_before[key]
                                       for key in ('ListenOverflows', 'ListenDrops')}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('controller', type=Path)
    parser.add_argument('node', type=Path)
    parser.add_argument('--node-tests', type=Path, default=ROOT.parent / 'node/tests')
    parser.add_argument('--requests', type=int, default=300)
    args = parser.parse_args()
    if args.requests < 1:
        parser.error('--requests must be positive')
    controller, node = args.controller.resolve(), args.node.resolve()
    NativeUpdateTest.setUpClass()
    try:
        result = traffic_and_updates(controller, node, args.node_tests, args.requests, (4, 64))
        result['release_verification'] = verification(controller, (8, 64))
        print(json.dumps(result, indent=2))
    finally:
        NativeUpdateTest.tearDownClass()


if __name__ == '__main__':
    main()
