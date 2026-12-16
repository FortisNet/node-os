#!/usr/bin/env python3
"""A user rents two sandboxes from a node, uploads Python applications and calls them by URL.

The real node (UID 10001) serves HTTP, the root broker runs the applications
under real gVisor. Disposable Linux only.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from sandbox_broker_test import python_image

GRANT = 'grant-token-for-this-test-only'
PORT = 18080

CALCULATOR = b'''#!/usr/bin/python3\n"""Adds numbers. It is its own web server: every path below its address is its own."""
import json, socketserver
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
VERSION = 1

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == '/':
            return self.reply(200, 'text/html', '<a href="sum?a=2&b=40">sum</a>')
        if url.path == '/sum':
            return self.reply(200, 'application/json', json.dumps({'sum': int(query['a'][0]) + int(query['b'][0]), 'version': VERSION}))
        if url.path == '/api/v1/deep/path':
            return self.reply(200, 'application/json', json.dumps({'path': self.path, 'prefix': self.headers.get('Fortis-Prefix'),
                                                                   'sandbox': self.headers.get('Fortis-Sandbox'), 'app': self.headers.get('Fortis-App')}))
        if url.path == '/old':
            self.send_response(302); self.send_header('Location', '/sum?a=1&b=1'); self.send_header('Content-Length', '0')
            self.send_header('Set-Cookie', 'session=1'); self.end_headers(); return
        if url.path == '/outside':
            import socket
            try: socket.create_connection(('1.1.1.1', 80), 2); return self.reply(200, 'application/json', '{"network":true}')
            except OSError: return self.reply(200, 'application/json', '{"network":false}')
        self.reply(404, 'application/json', '{"error":"the calculator has no such page"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        numbers = json.loads(body)['numbers']
        self.reply(200, 'application/json', json.dumps({'sum': sum(numbers), 'type': self.headers.get('Content-Type')}))
    def reply(self, status, kind, text):
        data = text.encode()
        self.send_response(status); self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def address_string(self): return 'node'
    def log_message(self, *args): pass

class Server(socketserver.UnixStreamServer):
    def get_request(self): return super().get_request()[0], ('node', 0)

Server('/run/app/http.sock', Handler).serve_forever()
'''

NOTES = b'''#!/usr/bin/python3\n"""Keeps its owner's notes. Only the owner may call it; the node says who is calling."""
import json, socketserver
from http.server import BaseHTTPRequestHandler
notes = []

class Handler(BaseHTTPRequestHandler):
    def do_GET(self): self.reply({'caller': self.headers.get('Fortis-Caller'), 'notes': notes})
    def do_POST(self):
        notes.append(self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()); self.reply({'kept': len(notes)})
    def reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def address_string(self): return 'node'
    def log_message(self, *args): pass

class Server(socketserver.UnixStreamServer):
    def get_request(self): return super().get_request()[0], ('node', 0)

Server('/run/app/http.sock', Handler).serve_forever()
'''


def request(method, path, body=None, token=None, kind=None):
    connection = http.client.HTTPConnection('127.0.0.1', PORT, timeout=40)
    headers = {}
    if token: headers['Authorization'] = 'Bearer ' + token
    if kind: headers['Content-Type'] = kind
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    parsed = json.loads(data) if data and response.getheader('Content-Type', '').startswith('application/json') else data
    return response.status, parsed, response


def main():
    assert os.environ.get('FORTIS_DISPOSABLE_SANDBOX_TEST') == '1'
    assert Path('/.dockerenv').exists() and os.geteuid() == 0
    manager, node = (str(Path(x).resolve()) for x in sys.argv[1:3])
    if b'FORTIS_NATIVE_SANDBOX_CANARY' not in Path(node).read_bytes():
        print(json.dumps({'passed': True, 'skipped': 'this node has no sandbox service'}))
        return
    cg = Path('/sys/fs/cgroup'); (cg / 'test-control').mkdir()
    for pid in (cg / 'cgroup.procs').read_text().split():
        try: (cg / 'test-control/cgroup.procs').write_text(pid)
        except ProcessLookupError: pass
    (cg / 'cgroup.subtree_control').write_text('+cpu +memory +pids')
    for registry in ('/etc/subuid', '/etc/subgid'):
        Path(registry).write_text('fortis-sandbox:1048576:262144\n')
    spool = Path('/var/lib/fortis-sandbox-spool'); spool.mkdir(mode=0o700); os.chown(spool, 10001, 10001)
    python_image('native-v1')
    runtime = Path('/usr/local/bin/runsc')
    policy = Path('/root/policy.json')
    policy.write_text(json.dumps({'schemaVersion': 1, 'runtimeSha256': hashlib.sha256(runtime.read_bytes()).hexdigest(),
                                  'maxJobs': 4, 'cpuBudgetMillicores': 2000, 'memoryBudgetMiB': 1024,
                                  'spoolRoot': str(spool), 'maxBundleMiB': 1, 'diskBudgetMiB': 64,
                                  'endpointRoot': '/run/fortis-sandbox/apps', 'programStoreMiB': 8}))
    policy.chmod(0o600)
    control = Path('/run/fortis-sandbox'); control.mkdir(mode=0o755)
    (control / 'apps').mkdir(mode=0o750); os.chown(control / 'apps', 0, 10001)
    data = Path('/var/lib/node-data'); data.mkdir(); os.chown(data, 10001, 10001)
    subprocess.run([manager, str(policy), 'init'], check=True, capture_output=True)
    supervisor = subprocess.Popen([manager, str(policy), 'supervise'], stdout=subprocess.DEVNULL)
    time.sleep(.4)
    broker = subprocess.Popen([manager, str(policy), 'broker', str(control / 'node.sock'), '10001'], stdout=subprocess.DEVNULL)
    environment = {'PATH': '/usr/bin:/bin', 'FORTIS_KV_DIR': str(data), 'FORTIS_NATIVE_SANDBOX_CANARY': '1',
                   'FORTIS_SANDBOX_GRANT_TOKEN': GRANT}
    # Only the sandbox service: the others need the network this container does not have.
    for other in ('PRICE_ROUTE_CANARY', 'NEWS_CANARY', 'AI_CANARY', 'NETWORK_CATALOG', 'ADDRESS_CANARY',
                  'CROSS_CHAIN_CANARY', 'ROBINHOOD_CANARY', 'DASHPAY_CANARY'):
        environment['FORTIS_NATIVE_' + other] = '0'
    log = open('/tmp/node.log', 'wb')
    server = subprocess.Popen([node, str(PORT)], env=environment, user=10001, group=10001, extra_groups=[],
                              stdout=log, stderr=log)
    checks = []
    try:
        end = time.monotonic() + 30
        while True:
            try:
                if request('GET', '/sandbox/s-none')[0] == 404: break
            except OSError:
                pass
            assert server.poll() is None and time.monotonic() < end, Path('/tmp/node.log').read_text()[-2000:]
            time.sleep(.2)

        # ---- The user rents two sandboxes. The grant token stands in for a payment.
        assert request('POST', '/api/v1/sandbox/sandboxes', b'{"owner":"alice","seconds":600}', kind='application/json')[0] == 401
        assert request('POST', '/api/v1/sandbox/sandboxes', b'{"owner":"alice","seconds":600}', 'wrong-token-of-enough-length',
                       'application/json')[0] == 401
        assert request('POST', '/api/v1/sandbox/sandboxes', b'{"owner":"alice","seconds":5}', GRANT, 'application/json')[0] == 400
        boxes = []
        for _ in range(2):
            status, box, _ = request('POST', '/api/v1/sandbox/sandboxes', b'{"owner":"alice","seconds":600}', GRANT, 'application/json')
            assert status == 201 and box['owner'] == 'alice' and len(box['ownerToken']) == 64, (status, box)
            assert box['url'] == '/sandbox/' + box['sandbox']
            boxes.append(box)
        first, second = boxes
        assert first['sandbox'] != second['sandbox'] and first['ownerToken'] != second['ownerToken']
        assert request('GET', first['url'])[1]['applications'] == []
        checks.append('two-sandboxes-rented')

        # ---- The user uploads Python applications.
        def upload(box, app, program, settings='', token=None):
            return request('PUT', f"/api/v1/sandbox/sandboxes/{box['sandbox']}/applications/{app}{settings}", program,
                           token or box['ownerToken'], 'application/octet-stream')

        def ready(url, token=None):
            end = time.monotonic() + 60
            while time.monotonic() < end:
                status, body, _ = request('GET', url, token=token)
                if status == 200: return body
                assert status == 502, (status, body)
                time.sleep(.3)
            summary = json.loads(subprocess.check_output([manager, str(policy), 'summary']))
            logs = {job['id']: subprocess.run([manager, str(policy), 'output', job['id']], capture_output=True, text=True).stdout[-400:]
                    for job in summary['jobs']}
            raise AssertionError(('application did not answer', url, [(j['id'], j['state'], j['reason'], j['exitCode']) for j in summary['jobs']],
                                  logs, Path('/tmp/node.log').read_text()[-600:], os.listdir('/run/fortis-sandbox/apps')))

        assert upload(first, 'calc', CALCULATOR, token='not-the-owner-token-xxxxxxxxxxxxxxxx')[0] == 401
        assert upload(first, 'calc', CALCULATOR, token=second['ownerToken'])[0] == 401
        assert upload(first, 'Calc', CALCULATOR)[0] == 404
        status, calc, _ = upload(first, 'calc', CALCULATOR, '?title=Adds%20two%20numbers')
        assert status == 201 and calc['url'] == first['url'] + '/calc/' and calc['access'] == 'public', (status, calc)
        assert calc['sha256'] == hashlib.sha256(CALCULATOR).hexdigest()
        assert upload(first, 'notes', NOTES, '?access=owner&title=Notes')[0] == 201
        assert upload(second, 'calc', CALCULATOR)[0] == 201
        assert upload(second, 'bad', CALCULATOR, '?access=everyone')[0] == 400
        checks.append('applications-uploaded-by-their-owner-only')

        # ---- Anyone calls a public application by its URL. The application routes its own paths.
        base = first['url'] + '/calc'
        assert ready(base + '/sum?a=2&b=40') == {'sum': 42, 'version': 1}
        status, body, response = request('GET', base + '/sum?a=2&b=40')
        assert response.getheader('Content-Security-Policy') == 'sandbox' and response.getheader('X-Content-Type-Options') == 'nosniff', response.getheaders()
        assert response.getheader('Content-Type') == 'application/json'
        assert response.getheader('cache-control') == 'no-store'
        status, body, _ = request('GET', base + '/api/v1/deep/path?x=1')
        assert status == 200 and body == {'path': '/api/v1/deep/path?x=1', 'prefix': base, 'sandbox': first['sandbox'],
                                          'app': 'calc'}, body
        status, body, response = request('GET', base + '/')
        assert status == 200 and body == b'<a href="sum?a=2&b=40">sum</a>' and response.getheader('Content-Type').startswith('text/html')
        assert request('GET', base)[0] == 200
        status, body, _ = request('GET', base + '/missing')
        assert (status, body) == (404, {'error': 'the calculator has no such page'})
        status, body, _ = request('POST', base + '/total', b'{"numbers":[1,2,3,36]}', kind='application/json')
        assert (status, body) == (200, {'sum': 42, 'type': 'application/json'})
        # A redirect inside the application stays inside it, and it cannot set cookies on the node's origin.
        status, _, response = request('GET', base + '/old')
        assert status == 302 and response.getheader('Location') == base + '/sum?a=1&b=1', response.getheaders()
        assert response.getheader('Set-Cookie') is None
        assert request('GET', base + '/outside')[1] == {'network': False}
        assert ready(second['url'] + '/calc/sum?a=1&b=2') == {'sum': 3, 'version': 1}
        checks += ['public-application-called-by-url', 'application-routes-its-own-paths', 'answers-isolated-from-the-node',
                   'redirect-stays-in-the-application', 'application-has-no-network']

        # ---- An application for its owner only. The node tells it who calls.
        notes = first['url'] + '/notes/'
        ready(notes, first['ownerToken'])
        assert request('GET', notes)[0] == 401 and request('GET', notes, token=second['ownerToken'])[0] == 401
        assert request('POST', notes, b'buy milk', first['ownerToken'], 'text/plain')[1] == {'kept': 1}
        assert request('GET', notes, token=first['ownerToken'])[1] == {'caller': 'alice', 'notes': ['buy milk']}
        assert request('GET', base + '/api/v1/deep/path', token=first['ownerToken'])[0] == 200
        checks.append('owner-only-application-and-caller-identity')

        # ---- An outside agent reads the sandbox page to learn what is offered.
        status, page, _ = request('GET', first['url'])
        assert status == 200 and page['owner'] == 'alice' and page['expired'] is False
        offered = {app['id']: app for app in page['applications']}
        assert set(offered) == {'calc', 'notes'} and offered['calc']['title'] == 'Adds two numbers'
        assert offered['calc']['state'] == 'running' and offered['calc']['url'] == base + '/'
        assert offered['notes']['access'] == 'owner' and offered['calc']['image'] == 'native-v1'
        assert 'ownerToken' not in json.dumps(page) and first['ownerToken'] not in json.dumps(page)
        assert request('GET', offered['calc']['url'] + 'sum?a=20&b=22')[1]['sum'] == 42
        assert request('GET', '/sandbox/s-0000000000000000000a')[0] == 404
        assert request('GET', '/api/v1/sandbox/sandboxes/' + first['sandbox'])[1] == page
        checks.append('sandbox-page-lists-applications')

        # ---- The owner replaces a program; the address stays, the old job ends.
        status, replaced, _ = upload(first, 'calc', CALCULATOR.replace(b'VERSION = 1', b'VERSION = 2'))
        assert status == 201 and replaced['sha256'] != calc['sha256']
        end = time.monotonic() + 60
        while time.monotonic() < end and request('GET', base + '/sum?a=2&b=40')[1] != {'sum': 42, 'version': 2}:
            time.sleep(.3)
        assert request('GET', base + '/sum?a=2&b=40')[1] == {'sum': 42, 'version': 2}
        jobs = json.loads(subprocess.check_output([manager, str(policy), 'summary']))
        assert jobs['used']['jobs'] == 3, jobs['used']
        # The program of the second sandbox's calculator was stored once and is the same file.
        assert len(list(Path('/var/lib/fortis-sandboxes/programs').iterdir())) == 3
        checks.append('program-replaced-in-place')

        # ---- The owner removes an application.
        managed = f"/api/v1/sandbox/sandboxes/{first['sandbox']}/applications/notes"
        assert request('DELETE', managed, token=second['ownerToken'])[0] == 401
        assert request('DELETE', managed, token=first['ownerToken'])[1] == {'removed': True}
        assert request('GET', notes, token=first['ownerToken'])[0] == 404
        assert [app['id'] for app in request('GET', first['url'])[1]['applications']] == ['calc']
        assert json.loads(subprocess.check_output([manager, str(policy), 'summary']))['used']['jobs'] == 2
        checks.append('application-removed')

        # ---- The sandboxes are one of the node's services: listed, with operations, and with
        # ---- statistics of their traffic on the service's page.
        services = {entry['id']: entry for entry in request('GET', '/node-services.json')[1]['services']}
        assert services['sandbox']['enabled'] and services['sandbox']['page'] == '/sandbox'
        index = request('GET', '/api/v1/sandbox')[1]
        operations = {(operation['method'], operation['path']) for operation in index['operations']}
        assert index['enabled'] and ('POST', '/api/v1/sandbox/sandboxes') in operations, index
        assert ('PUT', '/api/v1/sandbox/sandboxes/{sandbox}/applications/{app}') in operations
        status, body, response = request('GET', '/sandbox')
        assert status == 200 and b'data-service-traffic="sandbox"' in body and b'rents a sandbox' in body
        traffic = request('GET', '/api/v1/sandbox/traffic?minutes=15')[1]
        assert traffic['retentionHours'] == 72 and traffic['bucketMinutes'] == 5
        routes = {(route['method'], route['path']): route['id'] for route in traffic['routes']}

        def answered(method, path):
            one = request('GET', f'/api/v1/sandbox/traffic?minutes=15&route={routes[method, path]}')[1]
            return sum(bucket['ok'] + bucket['error'] + bucket['other'] for bucket in one['buckets'])
        calls, created = answered('GET', '/sandbox/{sandbox}/{app}/*'), answered('POST', '/api/v1/sandbox/sandboxes')
        assert calls >= 10 and created >= 5, (calls, created, traffic['buckets'][-1])
        assert answered('PUT', '/api/v1/sandbox/sandboxes/{sandbox}/applications/{app}') >= 6
        # The host's own report, passed on by the node, is absent here: nothing publishes one in this test.
        assert request('GET', '/sandbox.json')[0] == 503
        checks.append('service-directory-and-traffic-statistics')

        # ---- The operator switches the service off from the command line: its routes are gone.
        server.terminate(); server.wait(20)
        server = subprocess.Popen([node, '--disable-service', 'sandbox', str(PORT)],
                                  env={k: v for k, v in environment.items() if k != 'FORTIS_NATIVE_SANDBOX_CANARY'},
                                  user=10001, group=10001, extra_groups=[], stdout=log, stderr=log)
        end = time.monotonic() + 30
        while True:
            try:
                if request('GET', '/node-services.json')[0] == 200: break
            except OSError:
                pass
            assert server.poll() is None and time.monotonic() < end
            time.sleep(.2)
        services = {entry['id']: entry for entry in request('GET', '/node-services.json')[1]['services']}
        assert services['sandbox']['enabled'] is False
        assert request('GET', base + '/sum?a=2&b=40')[0] == 404 and request('GET', first['url'])[0] == 404
        assert request('POST', '/api/v1/sandbox/sandboxes', b'{"owner":"alice","seconds":600}', GRANT, 'application/json')[0] == 404
        assert request('GET', '/sandbox')[0] == 200  # The page stays, and says the service is off.
        # On again, as the default is: the sandboxes and their applications are still there.
        server.terminate(); server.wait(20)
        server = subprocess.Popen([node, str(PORT)], env={k: v for k, v in environment.items() if k != 'FORTIS_NATIVE_SANDBOX_CANARY'},
                                  user=10001, group=10001, extra_groups=[], stdout=log, stderr=log)
        end = time.monotonic() + 30
        while True:
            try:
                if request('GET', base + '/sum?a=2&b=40')[0] == 200: break
            except OSError:
                pass
            assert server.poll() is None and time.monotonic() < end
            time.sleep(.2)
        assert request('GET', base + '/sum?a=2&b=40')[1] == {'sum': 42, 'version': 2}
        checks.append('service-switched-off-and-on-from-the-command-line')
    finally:
        server.terminate(); server.wait(20)
        broker.terminate(); broker.wait(30)
        supervisor.terminate(); supervisor.wait(60)
    print(json.dumps({'passed': True, 'checks': checks}))


if __name__ == '__main__':
    main()
