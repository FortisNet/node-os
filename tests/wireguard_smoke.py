#!/usr/bin/env python3
"""Test the WireGuard pilot with two Linux network namespaces and a local CA."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request

from two_node_wallet_smoke import Host, TOOLS_IMAGE, install, package, run, until
from public_price_device_probe import call, pb_bytes, pb_text, text_field


def device(host):
    status, body = call(host.opener, 'POST', host.url + '/v1/devices/challenge', timeout=3)
    assert status == 200
    attestation = pb_text(1, 'development') + pb_text(2, text_field(body, 1))
    enrollment = pb_text(1, 'macos') + pb_text(2, 'wireguard-lab') + pb_bytes(3, attestation)
    status, body = call(host.opener, 'POST', host.url + '/v1/devices', body=enrollment, timeout=3)
    assert status == 201
    return text_field(body, 1), text_field(body, 2)


def claim(host, public_key, token=None, renew=False):
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    request = Request(host.url + '/api/v1/wireguard/peers',
                      data=json.dumps({'publicKey': public_key, **({'renew': True} if renew else {})}).encode(),
                      headers=headers)
    try:
        with host.opener.open(request, timeout=3) as reply:
            assert reply.headers['Cache-Control'] == 'no-store'
            return reply.status, json.load(reply)
    except HTTPError as error:
        with error:
            return error.code, None


def own_peer(host, token=None, *, method='GET', query=''):
    headers = {'Authorization': f'Bearer {token}'} if token else {}
    request = Request(host.url + '/api/v1/wireguard/peers/me' + query, method=method, headers=headers)
    try:
        with host.opener.open(request, timeout=4) as reply:
            assert reply.headers['Cache-Control'] == 'no-store'
            return reply.status, json.load(reply)
    except HTTPError as error:
        with error:
            return error.code, None


def wireguard_status(host):
    result = host.fortis('wireguard', 'status', ok=None)
    return json.loads(result.stdout) if result.returncode == 0 else {}


def public_stats(host):
    code, body = host.request('/wireguard.json')
    return json.loads(body) if code == 200 else {}


def history_rows(host):
    """The current interval from the report and the closed ones from the history file."""
    code, body = host.request('/wireguard-history.json')
    closed = json.loads(body)['buckets'] if code == 200 else []
    return closed + public_stats(host).get('buckets', [])


def check_console(host, device_id):
    master, slave = pty.openpty()
    process = subprocess.Popen(['docker', 'exec', '-it', host.name, 'fortis'],
                               stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)

    def expect(marker):
        output = b''
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.25)[0]:
                output += os.read(master, 4096)
                if marker in output:
                    return
        raise AssertionError(f'Console did not render {marker!r}')

    try:
        expect(b'\x1b[?1049h')
        os.write(master, b'9')
        expect(device_id.encode())
        os.write(master, b'\r')
        expect(b'fortis wireguard ')
        os.write(master, b'status\r')
        expect(b'"nodeManaged":true')
        os.write(master, b'\r')
        expect(b'\x1b[?1049h')
        os.write(master, b'q')
        deadline = time.monotonic() + 8
        while process.poll() is None and time.monotonic() < deadline:
            if select.select([master], [], [], 0.25)[0]:
                try:
                    os.read(master, 4096)
                except OSError:
                    break
        assert process.wait(timeout=2) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(master)



def counter(host, name):
    result = host.shell(['nft', 'list', 'counter', 'inet', 'fortis_wireguard', name])
    words = result.stdout.split()
    return int(words[words.index('packets') + 1])


HELPER = '^/usr/libexec/fortis/native-controller /etc/fortis/orchestrator.conf wireguard-service$'

EXIT_RESPONDER = """
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
from threading import Thread

def resolver():
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(('0.0.0.0', 53))
    while True:
        payload, peer = udp.recvfrom(512)
        if len(payload) >= 12:
            udp.sendto(payload[:2] + bytes.fromhex('81800001000000000000') + payload[12:], peer)

class Server(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        reply = b'x' * 131072 if self.path == '/large' else self.client_address[0].encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)
        self.wfile.flush()

Thread(target=resolver, daemon=True).start()
ThreadingHTTPServer(('0.0.0.0', 8080), Server).serve_forever()
"""

EXIT_STREAM = """
from http.client import HTTPConnection
import sys

connection = HTTPConnection(sys.argv[1], 8080, timeout=2)
connection.connect()
original = connection.sock
for _ in sys.stdin:
    try:
        connection.request('GET', '/')
        reply = connection.getresponse()
        assert connection.sock is original and reply.status == 200
        print(reply.read().decode(), flush=True)
    except TimeoutError:
        print('blocked', flush=True)
        break
"""


def signal_helper(host, signal):
    host.shell(['pkill', signal, '-f', HELPER])


def helper_pid(host):
    return host.shell(['pgrep', '-f', HELPER], ok=None).stdout.strip()


def exercise(args, scratch, host, client):
    private_key, public_key = scratch / 'signing.pem', scratch / 'release-public.pem'
    run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', private_key)
    run('openssl', 'pkey', '-in', private_key, '-pubout', '-out', public_key)
    release = package(scratch, 'wireguard-lab', args.release, private_key)
    private_key.unlink()
    host.start(public_key, environment={
        'FORTIS_NATIVE_WIREGUARD': '1',
        'FORTIS_NATIVE_WIREGUARD_ENDPOINT': 'wireguard.test:51820',
        'FORTIS_NATIVE_WIREGUARD_PEERS': '1',
        'FORTIS_NATIVE_WIREGUARD_LEASE_SECONDS': '50',
        'FORTIS_NATIVE_WIREGUARD_PEER_KBYTES': '24',
        'FORTIS_NATIVE_WIREGUARD_TOTAL_KBYTES': '96',
        'FORTIS_NATIVE_WIREGUARD_UDP_PACKETS': '120',
    })
    until(lambda: 'interface' in wireguard_status(host), 'WireGuard control socket', 25)
    original = wireguard_status(host)
    # The helper keeps CAP_NET_ADMIN (bit 12) and nothing else, for itself
    # and for the tools it starts, and has none of the supervisor's variables.
    proc = host.shell(['sh', '-ec', f'pid=$(pgrep -f "{HELPER}"); grep -E "^(CapEff|CapPrm|CapBnd|NoNewPrivs)" '
                                    '/proc/$pid/status; tr "\\0" "\\n" < /proc/$pid/environ | cut -d= -f1']).stdout.split()
    assert proc == ['CapPrm:', '0000000000001000', 'CapEff:', '0000000000001000', 'CapBnd:', '0000000000001000',
                    'NoNewPrivs:', '1', 'PATH', 'TZ'], proc
    assert original['configuredPeers'] == 0 and original['peerLimit'] == 1
    install(host, release)
    assert b'WireGuard Protocol' in host.request('/')[1]
    assert b'Traffic per five minutes' in host.request('/wireguard')[1]
    assert public_stats(host)['historyBuckets'] == 864
    authority_ip = run('docker', 'inspect', '-f',
                       '{{(index .NetworkSettings.Networks "bridge").IPAddress}}', host.authority).stdout.strip()
    run('docker', 'run', '-d', '--name', client, '--cap-add', 'NET_ADMIN', TOOLS_IMAGE, 'sleep', '300')

    def execute(*argv, **kwargs):
        return run('docker', 'exec', client, *argv, **kwargs)

    execute('apk', 'add', '--no-cache', 'wireguard-tools-wg', 'curl', 'python3')
    run('docker', 'cp', host.ca, f'{client}:/tmp/ca.pem')
    keys = execute('sh', '-ec', 'umask 077; wg genkey > /tmp/client.key; wg pubkey < /tmp/client.key; '
                                'wg genkey | wg pubkey').stdout.splitlines()
    device_id, token = device(host)
    assert claim(host, keys[0])[0] == 401
    assert claim(host, 'bad-key', token)[0] == 400
    assert claim(host, keys[0], token)[0] == 403
    host.fortis('wireguard', 'approve', device_id, keys[0])
    assert claim(host, keys[1], token)[0] == 403
    another_id, another_token = device(host)
    assert claim(host, keys[0], another_token)[0] == 403
    assert host.fortis('wireguard', 'approve', another_id, keys[1], ok=False).stdout.strip() == 'FULL'
    assert json.loads(host.fortis('wireguard', 'status').stdout)['reservedSlots'] == 1
    status, lease = claim(host, keys[0], token)
    assert status == 200 and lease['serverPublicKey'] == original['publicKey']
    assert lease['endpoint'] == 'wireguard.test:51820'
    assert claim(host, keys[0], token) == (200, lease)
    assert len(lease['allowedIps']) == 1 and lease['allowedIps'][0].endswith('/32')
    gateway = lease['allowedIps'][0].split('/')[0]
    execute('ip', 'link', 'add', 'peer0', 'type', 'wireguard')
    execute('ip', 'addr', 'add', lease['address'], 'dev', 'peer0')
    execute('ip', 'link', 'set', 'peer0', 'up')
    execute('ip', 'route', 'add', lease['allowedIps'][0], 'dev', 'peer0')

    def configure_peer():
        # Force a new handshake after the host kernel peer is recreated.
        execute('wg', 'set', 'peer0', 'peer', lease['serverPublicKey'], 'remove')
        execute('wg', 'set', 'peer0', 'private-key', '/tmp/client.key', 'peer', lease['serverPublicKey'],
                'allowed-ips', lease['allowedIps'][0], 'endpoint', f'{authority_ip}:51820')

    def tunnel(path='/healthz', *, ok=True):
        return execute('curl', '-fsS', '--max-time', '3', '--cacert', '/tmp/ca.pem',
                       '--connect-to', f'127.0.0.1:443:{gateway}:443', '-o', '/dev/null',
                       'https://127.0.0.1' + path, ok=ok)

    configure_peer()
    tunnel()
    assert execute('curl', '-fsS', '--max-time', '1', f'http://{gateway}/', ok=False).returncode == 28
    peers = json.loads(host.fortis('wireguard', 'peers').stdout)
    assert len(peers) == 1 and peers[0]['deviceId'] == device_id
    assert all(peers[0][name] > 0 for name in ('lastHandshake', 'rxBytes', 'txBytes'))
    code, own = own_peer(host, token, query=f'?deviceId={another_id}')
    assert code == 200 and own['deviceId'] == device_id and own['publicKey'] == keys[0]
    assert own['rxBytes'] > 0 and own['lastHandshake'] > 0 and own['buckets']
    assert own['allowedIps'] == lease['allowedIps']
    assert own['bucketMs'] == 300000 and own['historyBuckets'] == 864
    assert own['buckets'][0]['startMs'] % 300000 == 0
    assert own_peer(host, token, query='?page=35')[1]['buckets'] == []
    assert own_peer(host, token, query='?page=36')[0] == 400
    assert own_peer(host, another_token, query=f'?deviceId={device_id}')[0] == 404
    assert own_peer(host)[0] == 401
    assert own_peer(host, token, method='DELETE')[0] == 403
    admin = json.loads(host.fortis('wireguard', 'peer', device_id).stdout)
    assert admin['deviceId'] == device_id and 'remoteEndpoint' in admin
    assert 'remoteEndpoint' not in own
    assert json.loads(host.fortis('wireguard', 'show', 'listen-port').stdout)['output'] == '51820'
    assert host.fortis('wireguard', 'show', 'private-key', ok=False).returncode != 0
    host.fortis('wireguard', 'keepalive', device_id, '15')
    assert own_peer(host, token)[1]['keepaliveSeconds'] == 15
    host.fortis('wireguard', 'peer-endpoint', device_id, admin['remoteEndpoint'])
    assert json.loads(host.fortis('wireguard', 'peer', device_id).stdout)['configuredEndpoint'] == admin['remoteEndpoint']
    for marker in (device_id.encode(), keys[0].encode(), b'deviceId', b'lastHandshake', b'remoteEndpoint'):
        assert marker not in host.request('/wireguard.json')[1]
    # One peer is fewer than the public minimum of three: the report keeps the
    # counts and drops and leaves out the traffic of what is a single device.
    report = public_stats(host)
    assert report['trafficWithheld'] is True and report['configuredPeers'] == 1 and 'rxBytes' not in report
    assert host.shell(['nft', 'list', 'set', 'inet', 'fortis_wireguard', 'udp_ipv4'], ok=None).returncode == 0
    print('Public aggregate dashboard, private peer history, and cross-device isolation passed', flush=True)
    print('Enrollment, peer cap, kernel handshake, and HTTPS-only access passed', flush=True)

    host.stop_candidate()
    until(lambda: claim(host, keys[0], token) == (200, lease), 'node worker recovery', 12)
    assert json.loads(host.fortis('wireguard', 'peers').stdout)[0]['lastHandshake'] == peers[0]['lastHandshake']
    tunnel()
    print('Node worker restarted with its WireGuard peer and handshake intact', flush=True)

    start_peer = counter(host, 'peer_dropped')
    start_udp = counter(host, 'udp_dropped')

    def sample_public():
        replies = []
        for _ in range(12):
            replies.append(host.request('/healthz')[0])
            time.sleep(0.35)
        return replies

    with ThreadPoolExecutor(max_workers=2) as pool:
        public = pool.submit(sample_public)
        tunnel('/assets/background.jpg', ok=None)
        execute('python3', '-c',
                'import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); '
                '[s.sendto(b"lab", (sys.argv[1],51820)) for _ in range(240)]', authority_ip)
        assert public.result() == [200] * 12
    peer_drops = counter(host, 'peer_dropped') - start_peer
    udp_drops = counter(host, 'udp_dropped') - start_udp
    assert peer_drops > 0 and udp_drops > 0, (peer_drops, udp_drops)
    until(lambda: public_stats(host).get('udpDrops', 0) >= udp_drops, 'public firewall samples', 10)
    assert own_peer(host, token)[1]['peerDrops'] > 0
    print(f'Peer policer dropped {peer_drops} packets; UDP policer dropped {udp_drops}; public HTTPS 12/12', flush=True)

    # Restart the host helper itself and check that it reconciles the durable
    # leases, preserves the identity, and never extends the lease.
    signal_helper(host, '-KILL')
    until(lambda: 'interface' in wireguard_status(host), 'WireGuard helper recovery', 16)
    assert claim(host, keys[0], token) == (200, lease)
    configure_peer()
    tunnel()
    host.fortis('wireguard', 'revoke', device_id)
    assert claim(host, keys[0], token)[0] == 403
    assert tunnel(ok=False).returncode == 28
    assert host.request('/healthz')[0] == 200
    print('Host helper recovery, server key persistence, and active revocation passed', flush=True)

    # Lower the aggregate rate below the per-peer rate to exercise it with
    # a single peer, then verify fail-closed expiry in the kernel.
    host.fortis('wireguard', 'set', 'TOTAL_KBYTES', '8')
    host.fortis('wireguard', 'set', 'LEASE_SECONDS', '10')

    def capped():
        status = wireguard_status(host)
        return status.get('totalKbytesPerSecond') == 8 and status.get('leaseSeconds') == 10

    until(capped, 'aggregate-limit configuration', 16)
    host.fortis('wireguard', 'approve', device_id, keys[0])
    status, lease = claim(host, keys[0], token)
    assert status == 200
    configure_peer()
    tunnel()
    tunnel('/assets/background.jpg', ok=None)
    total_drops = counter(host, 'total_dropped')
    assert total_drops > 0
    # The encrypted peer may still exist in WireGuard when the software
    # helper is paused. nftables must independently close access on time.
    signal_helper(host, '-STOP')
    try:
        until(lambda: time.time() * 1000 > lease['expiresAtMs'] + 250, 'kernel lease deadline', 12)
        assert host.shell(['wg', 'show', 'fortis-wg0', 'peers']).stdout.strip() == keys[0]
        assert tunnel(ok=False).returncode == 28
        # The node waits once for the stopped helper, then answers at once
        # for a while so that its HTTP workers stay free.
        assert own_peer(host, token)[0] == 503
        started = time.monotonic()
        assert own_peer(host, token)[0] == 503
        assert time.monotonic() - started < 0.4
    finally:
        signal_helper(host, '-CONT')
    until(lambda: not json.loads(host.fortis('wireguard', 'peers').stdout), 'expired peer removal', 12)
    until(lambda: claim(host, keys[0], token)[0] == 403, 'node asking the helper again', 6)
    assert host.request('/healthz')[0] == 200
    print(f'Aggregate policer dropped {total_drops} packets; kernel blocked expired lease while helper paused; '
          'expired peer removed; public HTTPS still healthy', flush=True)

    host.fortis('service', 'off', 'wireguard')
    until(lambda: public_stats(host).get('enabled') is False, 'disabled dashboard', 12)
    assert own_peer(host, token)[0] == 404
    # A record the helper cannot use is set aside. The helper still starts.
    host.shell(['sh', '-ec', 'echo "not a lease" >> /var/lib/fortis/state/wireguard/peers'])
    # With the service off the administrator still manages leases and blocks.
    host.fortis('wireguard', 'block', another_id)
    assert json.loads(host.fortis('wireguard', 'blocked').stdout) == [another_id]
    host.fortis('wireguard', 'unblock', another_id)
    assert json.loads(host.fortis('wireguard', 'peers').stdout) == []
    assert host.fortis('wireguard', 'approve', another_id, keys[1], ok=False).returncode != 0
    host.fortis('wireguard', 'set', 'ENROLL_COOLDOWN', '0')
    host.fortis('wireguard', 'set', 'NODE_MANAGED', '1')
    host.fortis('wireguard', 'set', 'LEASE_SECONDS', '50')
    host.fortis('service', 'on', 'wireguard')
    until(lambda: wireguard_status(host).get('nodeManaged'), 'delegated WireGuard mode', 20)
    assert host.shell(['cat', '/var/lib/fortis/state/wireguard/peers.rejected']).stdout == 'not a lease\n'
    assert claim(host, keys[0], token)[0] == 200
    assert claim(host, keys[1], another_token)[0] == 409
    assert own_peer(host, token, method='DELETE')[0] == 200
    assert own_peer(host, token)[0] == 404
    assert claim(host, keys[0], token)[0] == 200
    host.fortis('wireguard', 'block', device_id)
    assert claim(host, keys[0], token)[0] == 403
    assert device_id in json.loads(host.fortis('wireguard', 'blocked').stdout)
    host.fortis('wireguard', 'unblock', device_id)
    assert claim(host, keys[0], token)[0] == 200
    assert any(row['expired'] for row in history_rows(host))
    host.shell(['sh', '-ec', 'umask 077; wg genpsk >/tmp/test-peer.psk'])
    host.fortis('wireguard', 'preshared-key', device_id, '/tmp/test-peer.psk')
    assert own_peer(host, token)[1]['hasPresharedKey'] is True
    host.fortis('wireguard', 'preshared-key', device_id, 'off')
    assert own_peer(host, token)[1]['hasPresharedKey'] is False
    # Remove the firewall table behind the helper's back. It notices that
    # the kernel no longer matches the leases, restarts, and rebuilds the
    # rules with the same lease.
    status, fresh = claim(host, keys[0], token)
    assert status == 200 and wireguard_status(host)['lastFailure'] is None
    before = helper_pid(host)
    host.shell(['nft', 'delete', 'table', 'inet', 'fortis_wireguard'])
    # In a container nothing else filters the interface, so it must go down
    # or away within about a second, well before the rules are back.
    until(lambda: ',UP' not in host.shell(['ip', 'link', 'show', 'dev', 'fortis-wg0'], ok=None).stdout,
          'interface closed without its firewall', 4)
    until(lambda: helper_pid(host) not in ('', before) and 'interface' in wireguard_status(host),
          'firewall reconciliation', 40)
    assert 'firewall policy is missing' in wireguard_status(host)['lastFailure']['reason']
    assert claim(host, keys[0], token) == (200, fresh)
    assert fresh['address'].split('/')[0] in host.shell(['nft', 'list', 'map', 'inet', 'fortis_wireguard', 'peer_in']).stdout
    # A longer lease term and a new peer rate take effect in the running
    # helper. The administrator then renews the lease: the peer keeps its
    # WireGuard entry and address, and its firewall chain gets the new
    # deadline and the new rate.
    helper = helper_pid(host)
    number = fresh['address'].split('/')[0].rsplit('.', 1)[1]
    host.fortis('wireguard', 'set', 'LEASE_SECONDS', '3600')
    host.fortis('wireguard', 'set', 'PEER_KBYTES', '512')
    until(lambda: wireguard_status(host).get('peerKbytesPerSecond') == 512 and
          wireguard_status(host).get('leaseSeconds') == 3600, 'settings applied in place', 20)
    assert '512 kbytes/second' in host.shell(['nft', 'list', 'chain', 'inet', 'fortis_wireguard', f'lease_in_{number}']).stdout
    renewed = json.loads(host.fortis('wireguard', 'renew', device_id).stdout)
    assert renewed['address'] == fresh['address'] and renewed['expiresAtMs'] > fresh['expiresAtMs'] + 1000 * 1000
    assert claim(host, keys[0], token) == (200, renewed)
    assert helper_pid(host) == helper
    assert host.shell(['wg', 'show', 'fortis-wg0', 'peers']).stdout.strip() == keys[0]
    assert fresh['address'].split('/')[0] in host.shell(['nft', 'list', 'map', 'inet', 'fortis_wireguard', 'peer_out']).stdout
    # The device renews its own lease over HTTPS. With more than half of the
    # term left nothing changes. After the term is doubled, half is no longer
    # left, and the lease gets a full new term on the same peer.
    assert claim(host, keys[0], token, renew=True) == (200, renewed)
    host.fortis('wireguard', 'set', 'LEASE_SECONDS', '7200')
    until(lambda: wireguard_status(host).get('leaseSeconds') == 7200, 'longer lease term', 20)
    status, longer = claim(host, keys[0], token, renew=True)
    assert status == 200 and longer['address'] == renewed['address']
    assert longer['expiresAtMs'] > renewed['expiresAtMs'] + 1000 * 1000
    assert claim(host, keys[1], token, renew=True)[0] == 403
    assert claim(host, keys[1], another_token, renew=True)[0] == 404
    assert helper_pid(host) == helper
    check_console(host, device_id)
    # A device that leaves and enrolls again waits before its next fresh lease.
    host.fortis('wireguard', 'set', 'ENROLL_COOLDOWN', '30')
    until(lambda: wireguard_status(host).get('enrollCooldownSeconds') == 30, 'enrollment pause', 20)
    assert own_peer(host, token, method='DELETE')[0] == 200
    assert claim(host, keys[0], token)[0] == 200
    assert own_peer(host, token, method='DELETE')[0] == 200
    assert claim(host, keys[0], token)[0] == 429
    print('Live service toggles, retained aggregate history, delegated enrollment and removal, operator override, '
          'rejected lease record, offline lease commands, fail-closed firewall reconciliation, settings and renewal '
          'in place, and enrollment pause passed',
          flush=True)
    host.fortis('wireguard', 'off')
    until(lambda: host.shell(['test', '-S', '/run/fortis-wireguard/control.sock'], ok=None).returncode != 0,
          'WireGuard socket stopped', 12)
    host.fortis('wireguard', 'set-server-key')
    host.fortis('wireguard', 'on')
    until(lambda: wireguard_status(host).get('publicKey') not in (None, original['publicKey']),
          'new WireGuard server public key', 15)
    print('Interactive fortis controls and server key rotation passed', flush=True)


def exit_exercise(args, scratch, host, client, network, responder):
    key, public_key = scratch / 'exit-key.pem', scratch / 'exit-public.pem'
    run('openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', key)
    run('openssl', 'pkey', '-in', key, '-pubout', '-out', public_key)
    release = package(scratch, 'wireguard-exit-lab', args.release, key)
    key.unlink()
    host.start(public_key, authority_arguments=('--sysctl', 'net.ipv4.ip_forward=1'))
    install(host, release)
    # Exercise the VM firewall and helper in the same isolated Linux namespace.
    host.shell(['sh', '-ec', 'test -f /.dockerenv && rm /.dockerenv && nft -f /etc/nftables.nft'])
    host.fortis('wireguard', 'set', 'ENDPOINT', 'wireguard.test:51820')
    host.fortis('wireguard', 'on')
    until(lambda: 'interface' in wireguard_status(host), 'native WireGuard helper', 25)

    target, deny, source = '93.184.216.7', '93.184.216.8', '93.184.216.6'
    run('docker', 'network', 'create', '--internal', '--subnet', '93.184.216.0/24', network)
    run('docker', 'run', '-d', '--name', responder, '--cap-add', 'NET_ADMIN', TOOLS_IMAGE, 'sleep', '300')
    run('docker', 'exec', responder, 'apk', 'add', '--no-cache', 'python3', 'iproute2')
    run('docker', 'network', 'connect', '--ip', target, network, responder)
    run('docker', 'network', 'disconnect', 'bridge', responder)
    route = run('docker', 'exec', responder, 'ip', '-4', 'route', 'show', '93.184.216.0/24').stdout.split()
    run('docker', 'exec', responder, 'ip', 'addr', 'add', deny + '/24', 'dev', route[route.index('dev') + 1])
    run('docker', 'exec', '-d', responder, 'python3', '-c', EXIT_RESPONDER)
    run('docker', 'network', 'connect', '--ip', source, network, host.authority)
    route = host.shell(['ip', '-4', 'route', 'show', '93.184.216.0/24']).stdout.split()
    uplink = route[route.index('dev') + 1]
    endpoint = run('docker', 'inspect', '-f',
                   '{{(index .NetworkSettings.Networks "bridge").IPAddress}}', host.authority).stdout.strip()
    run('docker', 'run', '-d', '--name', client, '--cap-add', 'NET_ADMIN', TOOLS_IMAGE, 'sleep', '300')

    def peer(*argv, **kwargs):
        return run('docker', 'exec', client, *argv, **kwargs)

    peer('apk', 'add', '--no-cache', 'wireguard-tools-wg', 'curl', 'python3')
    run('docker', 'cp', host.ca, f'{client}:/tmp/ca.pem')
    pubkey = peer('sh', '-ec', 'umask 077; wg genkey > /tmp/exit.key; wg pubkey < /tmp/exit.key').stdout.strip()
    device_id, token = device(host)

    def enroll():
        host.fortis('wireguard', 'approve', device_id, pubkey)
        status, result = claim(host, pubkey, token)
        assert status == 200
        return result

    lease = enroll()
    gateway = lease['allowedIps'][0].split('/')[0]
    peer('ip', 'link', 'add', 'peer0', 'type', 'wireguard')
    peer('ip', 'addr', 'add', lease['address'], 'dev', 'peer0')
    peer('ip', 'link', 'set', 'peer0', 'up')
    peer('ip', 'route', 'replace', lease['allowedIps'][0], 'dev', 'peer0')

    def configure(lease, routes):
        peer('wg', 'set', 'peer0', 'peer', lease['serverPublicKey'], 'remove')
        peer('wg', 'set', 'peer0', 'private-key', '/tmp/exit.key', 'peer', lease['serverPublicKey'],
             'allowed-ips', routes, 'endpoint', f'{endpoint}:51820')

    def https():
        return peer('curl', '-fsS', '--max-time', '3', '--cacert', '/tmp/ca.pem',
                    '--connect-to', f'127.0.0.1:443:{gateway}:443', 'https://127.0.0.1/healthz',
                    ok=None).returncode == 0

    def fetch(address, **kwargs):
        return peer('curl', '-fsS', '--max-time', '2', f'http://{address}:8080', **kwargs)

    assert 'exitProfile' not in lease
    configure(lease, '0.0.0.0/0')
    peer('ip', 'route', 'replace', target + '/32', 'dev', 'peer0')
    until(https, 'HTTPS-only lease', 10)
    assert fetch(target, ok=False).returncode == 28
    host.fortis('wireguard', 'set', 'EXIT_IPV4', '1', ok=False)
    host.fortis('wireguard', 'set', 'EXIT_UPLINK', 'lo', ok=False)
    host.fortis('wireguard', 'set', 'EXIT_DNS', '169.254.169.254', ok=False)
    host.fortis('wireguard', 'set', 'EXIT_UPLINK', uplink)
    host.fortis('wireguard', 'set', 'EXIT_DNS', target)
    host.fortis('wireguard', 'set', 'EXIT_BLOCKED_CIDRS', deny + '/32')
    host.fortis('wireguard', 'set', 'EXIT_IPV4', '1')
    until(lambda: wireguard_status(host).get('exitReady'), 'IPv4 exit ready', 25)
    status, lease = claim(host, pubkey, token)
    assert status == 200 and lease['exitProfile'] == {'allowedIps': ['0.0.0.0/0'], 'dns': [target]}
    configure(lease, ','.join(lease['exitProfile']['allowedIps']))
    peer('ip', 'route', 'replace', endpoint + '/32', 'dev', 'eth0')
    peer('ip', 'route', 'replace', 'default', 'dev', 'peer0')
    until(lambda: fetch(target, ok=None).stdout.strip() == source, 'NATed IPv4 exit', 14)
    assert len(peer('curl', '-fsS', '--max-time', '3', f'http://{target}:8080/large').stdout) == 131072
    assert fetch(deny, ok=False).returncode == 28
    assert https()
    peer('python3', '-c',
         "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); "
         "q=bytes.fromhex('123401000001000000000000076578616d706c65036f72670000010001'); "
         "s.sendto(q,(sys.argv[1],53)); assert s.recv(512)[:4] == bytes.fromhex('12348180')", target)
    # Responder back toward the allocated lease, without an established flow.
    run('docker', 'exec', responder, 'ip', 'route', 'replace', lease['address'], 'via', source)
    run('docker', 'exec', '-d', client, 'python3', '-m', 'http.server', '8080')
    until(lambda: peer('curl', '-fsS', '--max-time', '1', 'http://127.0.0.1:8080',
                       ok=None).returncode == 0, 'client test listener', 8)
    run('docker', 'exec', responder, 'python3', '-c',
        "import socket,sys\n"
        "try:\n"
        "    socket.create_connection((sys.argv[1], 8080), timeout=1).close()\n"
        "except TimeoutError:\n"
        "    raise SystemExit(0)\n"
        "raise AssertionError('unsolicited connection reached the peer')", lease['address'].split('/')[0])

    def blocked_stream(action, *, recovering=False):
        until(lambda: fetch(target, ok=None).stdout.strip() == source,
              'exit stream established before ' + action.__name__, 8)
        process = subprocess.Popen(['docker', 'exec', '-i', client, 'python3', '-u', '-c', EXIT_STREAM, target],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            process.stdin.write('before\n')
            process.stdin.flush()
            assert select.select([process.stdout], [], [], 8)[0] and process.stdout.readline().strip() == source, action.__name__
            action()
            process.stdin.write('after\n')
            process.stdin.flush()
            assert select.select([process.stdout], [], [], 8)[0] and process.stdout.readline().strip() == 'blocked', action.__name__
            if not recovering:
                assert fetch(target, ok=False).returncode == 28
        finally:
            process.stdin.close()
            process.wait(timeout=8)

    def replace_peer():
        host.fortis('wireguard', 'revoke', device_id)
        assert fetch(target, ok=False).returncode == 28
        replacement = enroll()
        assert replacement['address'] == lease['address']
        configure(replacement, '0.0.0.0/0')
        until(lambda: fetch(target, ok=None).stdout.strip() == source, 'new connection after address reuse', 10)

    blocked_stream(replace_peer, recovering=True)
    host.fortis('wireguard', 'revoke', device_id)
    host.fortis('wireguard', 'set', 'LEASE_SECONDS', '14')
    until(lambda: wireguard_status(host).get('leaseSeconds') == 14, 'short exit leases', 15)
    lease = enroll()
    configure(lease, '0.0.0.0/0')

    def expire():
        signal_helper(host, '-STOP')
        until(lambda: time.time() * 1000 > lease['expiresAtMs'] + 250, 'exit lease deadline', 18)
        assert host.shell(['wg', 'show', 'fortis-wg0', 'peers']).stdout.strip() == pubkey

    try:
        blocked_stream(expire)
    finally:
        signal_helper(host, '-CONT')
    until(lambda: not json.loads(host.fortis('wireguard', 'peers').stdout), 'expired exit peer removed', 12)
    host.fortis('wireguard', 'set', 'LEASE_SECONDS', '60')
    until(lambda: wireguard_status(host).get('leaseSeconds') == 60, 'normal exit leases', 15)
    lease = enroll()
    configure(lease, '0.0.0.0/0')
    def disable():
        host.fortis('wireguard', 'set', 'EXIT_IPV4', '0')
        until(lambda: wireguard_status(host).get('exitConfigured') is False, 'exit disabled', 20)

    blocked_stream(disable)
    assert 'exitProfile' not in claim(host, pubkey, token)[1]
    configure(lease, '0.0.0.0/0')
    until(https, 'HTTPS after exit disable', 12)
    host.fortis('wireguard', 'set', 'EXIT_IPV4', '1')
    until(lambda: wireguard_status(host).get('exitReady'), 'exit re-enabled', 20)
    configure(lease, '0.0.0.0/0')
    old_pid = helper_pid(host)

    def reload_firewall():
        host.shell(['nft', '-f', '/etc/nftables.nft'])

    blocked_stream(reload_firewall, recovering=True)
    until(lambda: helper_pid(host) not in ('', old_pid) and wireguard_status(host).get('exitReady'),
          'exit recovered after firewall reload', 25)
    configure(lease, '0.0.0.0/0')
    until(lambda: fetch(target, ok=None).stdout.strip() == source, 'exit after firewall reload', 12)
    assert host.request('/healthz')[0] == 200
    print('IPv4 exit NAT, DNS, lease expiry, revocation, disable and firewall recovery passed', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--release', type=Path, required=True, help='directory containing fortis-node and manifest')
    parser.add_argument('--ipv4-exit', action='store_true', help='exercise native firewall and dedicated IPv4 exit')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='fortis-wireguard-') as folder:
        scratch = Path(folder)
        label = f'fortis-wg-{os.getpid()}'
        host = Host(label, args.image, scratch)
        client = label + '-peer'
        network, responder = label + '-uplink', label + '-responder'
        try:
            if args.ipv4_exit:
                exit_exercise(args, scratch, host, client, network, responder)
            else:
                exercise(args, scratch, host, client)
        except Exception:
            print(run('docker', 'logs', host.name, ok=None).stdout, flush=True)
            print(run('docker', 'logs', host.name, ok=None).stderr, flush=True)
            evidence = host.shell(['nft', '-c', '-f', '/var/lib/fortis/state/wireguard/nft-transaction'], ok=None)
            print(evidence.stderr, flush=True)
            raise
        finally:
            run('docker', 'rm', '-f', client, ok=None)
            host.cleanup()
            if args.ipv4_exit:
                run('docker', 'rm', '-f', responder, ok=None)
                run('docker', 'network', 'rm', network, ok=None)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
