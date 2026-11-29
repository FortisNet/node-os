#!/usr/bin/env python3
"""Measure maintenance HTTPS concurrency and cgroup limits in 1 GiB Docker."""

import argparse
import asyncio
from collections import Counter
from contextlib import ExitStack, contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time

REQUESTS = 1_000
CLIENT_TIMEOUT_SECONDS = 2
CONFIGURED = 10_240
TIMEOUTS = ('tls_timeouts', 'header_timeouts', 'write_timeouts')
MIB = 1024 * 1024
BASE = 32 * MIB
SLOT = 128 * 1024
PARENT = '/sys/fs/cgroup'
RESPONDER = PARENT + '/fortis/fortis-node-cache'
GET = b'GET /node-features.json HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'


async def https_burst(count, expected_hash):
    context = ssl.create_default_context(cafile='/shared/tls/ca.pem')
    launch_finished = 0.0

    async def fetch():
        nonlocal launch_finished
        launch_finished = time.monotonic()
        writer = None
        phase = 'connect_or_tls'
        try:
            async with asyncio.timeout(CLIENT_TIMEOUT_SECONDS):
                reader, writer = await asyncio.open_connection('127.0.0.1', 443, ssl=context)
                phase = 'http'
                writer.write(GET)
                await writer.drain()
                raw = await reader.readuntil(b'\r\n\r\n')
                status, *lines = raw.strip().split(b'\r\n')
                headers = dict(line.lower().split(b': ', 1) for line in lines)
                content = await reader.readexactly(int(headers[b'content-length']))
                if status == b'HTTP/1.1 200 OK' and headers.get(b'x-fortis-cache') == b'hit':
                    if (0 <= int(headers[b'age']) < 3 and headers[b'cache-control'] == b'no-store'
                            and hashlib.sha256(content).hexdigest() == expected_hash):
                        return 'hit'
                if (status == b'HTTP/1.1 503 Service Unavailable'
                        and b'x-fortis-cache' not in headers and headers.get(b'retry-after') == b'1'):
                    return 'miss'
                return 'unexpected_response'
        except (OSError, asyncio.IncompleteReadError) as error:
            return f'{phase}:{type(error).__name__}'
        finally:
            if writer:
                writer.close()

    started = time.monotonic()
    cpu_started = time.process_time()
    results = await asyncio.gather(*(fetch() for _ in range(count)))
    return {'attempts': count, 'outcomes': dict(Counter(results)),
            'started': started, 'launch_finished': launch_finished, 'finished': time.monotonic(),
            'client_cpu_ms': round((time.process_time() - cpu_started) * 1000),
            'client_timeout_seconds': CLIENT_TIMEOUT_SECONDS}


def socket_burst(count):
    # Withhold TLS so accepted connections occupy their slots until the
    # deadline. Run this separately from the HTTP counter checks.
    clients = []
    pending = {}
    outcomes = Counter()
    poller = select.poll()
    started = time.monotonic()
    try:
        for _ in range(count):
            client = socket.socket()
            clients.append(client)
            client.setblocking(False)
            result = client.connect_ex(('127.0.0.1', 443))
            if result == errno.EINPROGRESS:
                fd = client.fileno()
                pending[fd] = client
                poller.register(fd, select.POLLOUT)
            else:
                outcomes[errno.errorcode.get(result, 'connected' if result == 0 else str(result))] += 1
        submitted_ms = round((time.monotonic() - started) * 1000, 1)
        time.sleep(0.35)
        for fd, _ in poller.poll(0):
            result = pending.pop(fd).getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            outcomes[errno.errorcode.get(result, 'connected' if result == 0 else str(result))] += 1
        outcomes['pending'] = len(pending)
    finally:
        for client in clients:
            client.close()
    return {'attempts': len(clients), 'submitted_ms': submitted_ms, 'tcp_outcomes_at_sample': dict(outcomes)}


def stalled_socket(*, send_prefix):
    started = time.monotonic()
    with socket.create_connection(('127.0.0.1', 443), timeout=3) as client:
        if send_prefix:
            client.sendall(b'\x16')  # First byte of a TLS handshake record.
        assert client.recv(1) == b'', 'server unexpectedly wrote to the stalled TCP client'
    return {'elapsed_ms': round((time.monotonic() - started) * 1000)}


def worker():
    print('ready', flush=True)
    for line in sys.stdin:
        action, count, *args = line.split()
        if action == 'https':
            result = asyncio.run(https_burst(int(count), args[0]))
        elif action in ('silent', 'partial_tls'):
            result = stalled_socket(send_prefix=action == 'partial_tls')
        else:
            assert action == 'sockets'
            result = socket_burst(int(count))
        print(json.dumps(result), flush=True)


@contextmanager
def load_driver(host, processes):
    # The existing CA container shares the Node OS network namespace.
    # It keeps the client outside the memory-limited Node OS cgroup and
    # avoids measuring Docker Desktop's port forwarding under load.
    filename = Path(__file__).name
    command = ['docker', 'exec', '-i', host.authority, 'python3', f'/tests/{filename}', '--worker']
    with ExitStack() as stack:
        clients = [stack.enter_context(subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)) for _ in range(processes)]
        for client in clients:
            assert client.stdout.readline().strip() == 'ready'

        def burst(mode, count, *args):
            if mode != 'https':
                print(mode, count, *args, file=clients[0].stdin, flush=True)
                return json.loads(clients[0].stdout.readline())
            per_process, extra = divmod(count, processes)
            for index, client in enumerate(clients):
                print(mode, per_process + (index < extra), *args, file=client.stdin, flush=True)
            results = [json.loads(client.stdout.readline()) for client in clients]
            outcomes = Counter()
            for result in results:
                outcomes.update(result['outcomes'])
            started = min(result['started'] for result in results)
            return {
                'attempts': sum(result['attempts'] for result in results),
                'outcomes': dict(outcomes),
                'elapsed_ms': round((max(result['finished'] for result in results) - started) * 1000),
                'launch_span_ms': round((max(result['launch_finished'] for result in results) - started) * 1000),
                'client_processes': processes,
                'client_cpu_ms': sum(result['client_cpu_ms'] for result in results),
                'client_timeout_seconds': CLIENT_TIMEOUT_SECONDS,
            }

        try:
            yield burst
        finally:
            for client in clients:
                client.stdin.close()
            for client in clients:
                assert client.wait(timeout=10) == 0


def memory_state(host):
    paths = [f'{group}/{name}'
             for group in (PARENT, RESPONDER) for name in ('memory.max', 'memory.peak', 'memory.events')]
    result = host.shell(['sh', '-ec', 'for file do printf "%s\n" "$file"; cat "$file"; done', 'read-cgroups', *paths])
    sections = {path: result.stdout.split(path + '\n', 1)[1].split('\n/', 1)[0] for path in paths}
    return {
        group: {'limit_bytes': int(sections[group + '/memory.max']),
                'peak_bytes': int(sections[group + '/memory.peak']),
                'events': {key: int(value) for key, value in
                           (line.split() for line in sections[group + '/memory.events'].splitlines())}}
        for group in (PARENT, RESPONDER)
    }


def responder_cpu_us(host):
    counters = host.shell(['cat', f'{RESPONDER}/cpu.stat']).stdout.splitlines()
    return int(dict(line.split() for line in counters)['usage_usec'])


def check_lab(args, host, scratch, report):
    from https_cache_smoke import cache_stats, request, signal_update, update, wait_hit
    from two_node_wallet_smoke import CATALOG, install, package, run

    private, public = scratch / 'private.pem', scratch / 'public.pem'
    run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', private)
    run('openssl', 'pkey', '-in', private, '-pubout', '-out', public)
    baseline = package(scratch, 'capacity-baseline', args.baseline, private)
    candidate = package(scratch, 'capacity-candidate', args.candidate, private)
    host.start(public, memory_limit='1g')
    token = install(host, baseline)
    host.configure_readiness(token)
    host.fortis('cache', 'on')
    assert int(host.fortis('cache', 'connections', str(CONFIGURED)).stdout) == CONFIGURED
    idle = host.report()['host']['maintenanceCache']
    assert idle['enabled'] and idle['maxHttpsConnections'] == CONFIGURED
    assert idle['requests'] == 0
    configured_memory = int(run('docker', 'inspect', '--format', '{{.HostConfig.Memory}}', host.name).stdout)
    assert configured_memory == 1024 * MIB
    report['docker_memory_limit_bytes'] = configured_memory
    report['configured_connections'] = CONFIGURED
    status, _, original = request(host)
    assert status == 200

    with load_driver(host, args.https_client_processes) as burst, update(host, candidate) as process:
        _, _, body = wait_hit(host, 'signed update', process)
        assert body == original
        signal_update(host, '-STOP')
        try:
            before = cache_stats(host)
            available = before['available_bytes']
            cap = before['connection_limit']
            limit = before['memory_limit_bytes']
            report['active_budget'] = {'available_bytes': available, 'connection_limit': cap,
                                       'memory_limit_bytes': limit}
            cpu_before = responder_cpu_us(host)
            report['https_burst'] = load = burst('https', args.https_attempts, hashlib.sha256(original).hexdigest())
            load['responder_cpu_ms'] = round((responder_cpu_us(host) - cpu_before) / 1000)
            load['seed_remaining_ms_at_preflight'] = before['seed_remaining_ms']
            after = cache_stats(host)
            deltas = {key: after[key] - before[key] for key in ('hits', 'misses', 'bypasses')}
            report['https_burst']['keeper_delta'] = deltas
            report['https_burst']['peak_connections'] = after['peak_connections']
            report['https_burst']['server_timeouts'] = {key: after[key] - before[key] for key in TIMEOUTS}
            report['cgroups_after_https_burst'] = memory_state(host)
            print(json.dumps(report['https_burst']), flush=True)

            if args.https_only:
                report['cgroups'] = report['cgroups_after_https_burst']
            else:
                report['silent_socket'] = idle_probe = burst('silent', 1)
                quiet = cache_stats(host)
                idle_probe['tls_timeouts'] = quiet['tls_timeouts'] - after['tls_timeouts']
                report['partial_tls_socket'] = partial_probe = burst('partial_tls', 1)
                partial_probe['tls_timeouts'] = cache_stats(host)['tls_timeouts'] - quiet['tls_timeouts']
                socket_attempts = args.socket_attempts if args.socket_attempts is not None else cap + 256
                assert socket_attempts > cap, (socket_attempts, cap)
                report['cgroups_before_socket_burst'] = memory_state(host)
                report['socket_burst'] = sockets = burst('sockets', socket_attempts)
                final = cache_stats(host)
                sockets['peak_connections'] = final['peak_connections']
                report['cgroups'] = memory_state(host)
                print(json.dumps(sockets), flush=True)
        finally:
            signal_update(host, '-CONT')
        # Drive the authenticated post-promotion observation.
        deadline = time.monotonic() + 30
        while process.poll() is None and time.monotonic() < deadline:
            try:
                host.request(CATALOG, token, timeout=0.4)
            except OSError:
                pass
            time.sleep(0.15)
        assert process.poll() == 0

    assert host.active(candidate.name)
    assert request(host)[1].get('X-Fortis-Cache') is None
    cli = cache_stats(host)
    published = host.report()['host']['maintenanceCache']
    assert published['enabled'] and published['maxHttpsConnections'] == CONFIGURED
    for key in ('hits', 'misses', 'bypasses'):
        assert published[key] == cli[key], (published, cli)
    assert published['requests'] == sum(cli[key] for key in ('hits', 'misses', 'bypasses'))
    assert published['peakHttpsConnections'] == cli['peak_connections']
    assert published['activeResponderConnectionLimit'] == cli['connection_limit'] == 0
    assert published['activeResponderMemoryLimitBytes'] == cli['memory_limit_bytes'] == 0
    assert published['bodyBytes'] == cli['seed_bytes'] + cli['responder_bytes']
    report['published_counters'] = {key: published[key] for key in (
        'requests', 'hits', 'misses', 'bypasses', 'bodyBytes', 'peakHttpsConnections',
        'effectiveHttpsConnections', 'responderMemoryLimitBytes')}

    cgroups = report['cgroups']
    assert 0 < available <= configured_memory
    assert REQUESTS < cap < CONFIGURED
    assert cap == (available // 2 - BASE) // SLOT
    assert 0 < limit == cgroups[RESPONDER]['limit_bytes'] == BASE + cap * SLOT <= available // 2
    assert cgroups[PARENT]['limit_bytes'] == configured_memory
    for group in cgroups.values():
        assert 0 < group['peak_bytes'] <= group['limit_bytes'], group
        assert group['events']['oom'] == group['events']['oom_kill'] == 0, group
    outcomes = load['outcomes']
    assert sum(outcomes.values()) == args.https_attempts
    assert all(outcome in {'hit', 'miss'} or outcome.endswith(
        (':ConnectionResetError', ':BrokenPipeError', ':TimeoutError', ':IncompleteReadError'))
        for outcome in outcomes), outcomes
    completed_hits = outcomes.get('hit', 0)
    completed_misses = outcomes.get('miss', 0)
    assert completed_hits <= deltas['hits'], (outcomes, deltas)
    if args.https_attempts <= cap:
        assert completed_hits > 0, (outcomes, deltas)
    assert completed_misses <= deltas['misses'] and deltas['bypasses'] == 0, (outcomes, deltas)
    # A connection can fail after lookup, so some classified requests may
    # have no complete reply. A failure before TLS finishes cannot count.
    pre_http_failures = sum(count for outcome, count in outcomes.items() if outcome.startswith('connect_or_tls:'))
    assert sum(deltas.values()) <= args.https_attempts - pre_http_failures, (outcomes, deltas)
    report['all_https_requests_served_from_cache'] = completed_hits == args.https_attempts
    if args.require_all_hits:
        assert report['all_https_requests_served_from_cache'], load
        assert all(count == 0 for count in load['server_timeouts'].values()), load
    assert 1 < after['peak_connections'] <= min(args.https_attempts, cap)
    if args.https_only:
        return
    assert sockets['attempts'] == sum(sockets['tcp_outcomes_at_sample'].values()) == socket_attempts, sockets
    assert sockets['submitted_ms'] < 750, sockets
    assert sockets['tcp_outcomes_at_sample'].get('connected', 0) >= cap, sockets
    assert final['peak_connections'] == cap, final
    assert idle_probe['tls_timeouts'] == 1 and 650 <= idle_probe['elapsed_ms'] <= 1_400, idle_probe
    if args.require_all_hits:
        assert partial_probe['tls_timeouts'] == 1 and 1_850 <= partial_probe['elapsed_ms'] <= 2_650, partial_probe
    assert all(final[key] == after[key] for key in deltas), (final, after)


def main():
    from two_node_wallet_smoke import Host, run

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--https-attempts', type=int, default=REQUESTS, help='HTTPS requests offered together')
    parser.add_argument('--https-client-processes', type=int, default=1, help='load-generator processes')
    parser.add_argument('--https-only', action='store_true', help='skip additional stalled-socket and TCP bursts')
    parser.add_argument('--socket-attempts', type=int, help='TCP connections offered in the admission burst')
    parser.add_argument('--require-all-hits', action='store_true', help='fail unless all HTTPS requests complete as hits')
    args = parser.parse_args()
    if args.https_attempts < 2:
        parser.error('--https-attempts must be at least 2')
    if not 1 <= args.https_client_processes <= args.https_attempts:
        parser.error('--https-client-processes must be between 1 and --https-attempts')
    if args.https_only and args.socket_attempts is not None:
        parser.error('--https-only cannot be combined with --socket-attempts')
    if args.socket_attempts is not None and args.socket_attempts < 1:
        parser.error('--socket-attempts must be positive')
    report = {'passed': False, 'image': run('docker', 'image', 'inspect', '--format', '{{.Id}}', args.image).stdout.strip()}
    with tempfile.TemporaryDirectory(prefix='fortis-cache-capacity-') as directory:
        scratch = Path(directory).resolve()
        host = Host(f'fortis-cache-capacity-{os.getpid()}', args.image, scratch)
        try:
            check_lab(args, host, scratch, report)
            report['passed'] = True
        finally:
            try:
                args.report.parent.mkdir(parents=True, exist_ok=True)
                args.report.write_text(json.dumps(report, indent=2) + '\n')
            finally:
                host.cleanup()


if __name__ == '__main__':
    if sys.argv[1:] == ['--worker']:
        worker()
    else:
        main()
