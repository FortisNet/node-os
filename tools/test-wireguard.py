#!/usr/bin/env python3
"""Verify a real WireGuard handshake and tunneled HTTPS against a local Docker lab."""

import argparse
import ipaddress
from pathlib import Path
import ssl
import subprocess
import sys
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tests'))
from two_node_wallet_smoke import Host, NoRedirect, TOOLS_IMAGE, run, until  # noqa: E402
from wireguard_smoke import claim, device, own_peer, wireguard_status  # noqa: E402


def local_origin(value):
    url = urlsplit(value)
    if (url.scheme != 'https' or url.hostname != '127.0.0.1' or url.username is not None
            or url.path not in ('', '/') or url.query or url.fragment or not url.port):
        raise argparse.ArgumentTypeError('use the lab HTTPS origin, such as https://127.0.0.1:18443')
    return value.rstrip('/')


def test(args):
    host = Host(args.host, '', args.ca_file.parent)
    host.url = args.url
    host.opener = build_opener(ProxyHandler({}), NoRedirect(),
                               HTTPSHandler(context=ssl.create_default_context(cafile=str(args.ca_file))))
    status = wireguard_status(host)
    if not status.get('enabled') or not status.get('interface'):
        raise RuntimeError('enable WireGuard in the Node OS lab before running this test')
    if host.request('/healthz')[0] != 200:
        raise RuntimeError('the development node did not answer its public HTTPS health check')
    driver = run('docker', 'network', 'inspect', '--format', '{{.Driver}}', args.network).stdout.strip()
    if driver != 'bridge':
        raise RuntimeError('the test client needs an isolated Docker bridge network')

    client = f'fortis-wg-test-{uuid4().hex[:12]}'
    device_id = token = None
    approved = False
    run('docker', 'run', '-d', '--name', client, '--network', args.network,
        '--cap-add', 'NET_ADMIN', TOOLS_IMAGE, 'sleep', '300')

    def execute(*command):
        return run('docker', 'exec', client, *command)

    try:
        execute('apk', 'add', '--no-cache', 'curl', 'wireguard-tools-wg')
        run('docker', 'cp', args.ca_file, f'{client}:/tmp/fortis-test-ca.pem')
        # Only the public half crosses the container boundary.
        public_key = execute('sh', '-ec',
                             'umask 077; wg genkey > /tmp/peer.key; wg pubkey < /tmp/peer.key').stdout.strip()
        device_id, token = device(host)
        host.fortis('wireguard', 'approve', device_id, public_key)
        approved = True
        code, lease = claim(host, public_key, token)
        if code != 200:
            raise RuntimeError(f'the approved device could not claim its lease (HTTP {code})')

        allowed, = lease['allowedIps']
        gateway = str(ipaddress.IPv4Interface(allowed).ip)
        origin = urlsplit(host.url)
        https_port = status.get('httpsPort', 443)
        execute('ip', 'link', 'add', 'peer0', 'type', 'wireguard')
        execute('ip', 'addr', 'add', lease['address'], 'dev', 'peer0')
        execute('wg', 'set', 'peer0', 'private-key', '/tmp/peer.key', 'peer', lease['serverPublicKey'],
                'endpoint', args.endpoint or lease['endpoint'], 'allowed-ips', allowed)
        execute('ip', 'link', 'set', 'peer0', 'up')
        execute('ip', 'route', 'add', allowed, 'dev', 'peer0')
        execute('curl', '--fail', '--silent', '--show-error', '--max-time', '8',
                '--cacert', '/tmp/fortis-test-ca.pem',
                '--connect-to', f'{origin.hostname}:{origin.port}:{gateway}:{https_port}',
                host.url + '/healthz')

        def observed():
            status_code, stats = own_peer(host, token)
            return status_code == 200 and all(stats.get(key, 0) > 0 for key in ('lastHandshake', 'rxBytes', 'txBytes'))

        until(observed, 'a successful handshake and traffic counters for the test peer', 15)
    finally:
        try:
            try:
                if approved:
                    host.fortis('wireguard', 'revoke', device_id)
            finally:
                if token:
                    request = Request(host.url + '/v1/devices/revoke', method='POST',
                                      headers={'Authorization': f'Bearer {token}'})
                    with host.opener.open(request, timeout=5):
                        pass
        finally:
            run('docker', 'rm', '-f', client)
    print('PASS: CLI approval, WireGuard handshake, verified HTTPS over the tunnel, and peer cleanup.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True, help='running Node OS lab container')
    parser.add_argument('--url', required=True, type=local_origin, help='published loopback HTTPS origin')
    parser.add_argument('--ca-file', required=True, type=Path, help='public certificate of the lab CA')
    parser.add_argument('--network', default='bridge', help='Docker network that can reach the server UDP endpoint')
    parser.add_argument('--endpoint', help='override the server UDP address inside the client network')
    args = parser.parse_args()
    try:
        test(args)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f'test-wireguard: {error}\n')


if __name__ == '__main__':
    main()
