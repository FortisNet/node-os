#!/usr/bin/env python3
"""Host update state-machine contracts; a fake crun never starts real containers."""
import concurrent.futures
import hashlib
import html
import fcntl
import json
import os
import re
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import platform
import pty
import select
import signal
import termios
import unittest

# Releases are per processor architecture; the orchestrator under test accepts its own.
PORTS_PER_WORKER = 2500
ARCHITECTURE = {'arm64': 'aarch64', 'amd64': 'x86_64'}.get(platform.machine(), platform.machine())

from acme_fixture import Authority
from store_fixture import Store
from tls_ca import create_certificates

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import publish_release  # noqa: E402
CRUN = r'''#!/usr/bin/env python3
# Stands in for the container runtime: "run" stays in the foreground like the
# real one, so the keeper observes a real child, real signals and real exits.
# It then answers HTTP on the sockets the keeper passed in, as the node would,
# so the controller's own client is what the tests exercise.
import json,os,pathlib,select,signal,socket,ssl,sys,time
p=pathlib.Path(os.environ['NATIVE_FIXTURE'])
a=sys.argv[3:]
with (p/'commands').open('a') as f:f.write(json.dumps(a)+'\n')
def load():return json.loads((p/'state.json').read_text())
def save(s):
 t=p/('state.%d.tmp'%os.getpid());t.write_text(json.dumps(s));os.replace(t,p/'state.json')
if a[0]=='delete':sys.exit(0)
if a[0]=='kill':
 pid=load().get('pids',{}).get(a[1])
 if not pid:sys.exit(1)
 with (p/'signals').open('a') as f:f.write(a[1]+' '+a[2]+'\n')
 try:os.kill(pid,signal.SIGHUP if a[2]=='SIGHUP' else signal.SIGKILL if a[2]=='SIGKILL' or (p/'force-kill').exists() else signal.SIGTERM)
 except ProcessLookupError:sys.exit(1)
 sys.exit(0)
if a[0]!='run':sys.exit(2)
name=a[-1];bundle=pathlib.Path(a[a.index('--bundle')+1]);preflight='-preflight-' in name;page=name.endswith('-page')
config=json.loads((bundle/'config.json').read_text())
count=int(a[a.index('--preserve-fds')+1]);listeners=[];sockets={}
for fd in range(3,3+count):
 sockets[fd]=socket.socket(fileno=os.dup(fd))
 if sockets[fd].family == socket.AF_INET:
  host,port=sockets[fd].getsockname();listeners.append('%s:%d'%(host,port))
(p/('config-preflight.json' if preflight else 'config-page.json' if page else 'config-node.json')).write_text(json.dumps({'config':config,'listeners':listeners}))
s=load();root=None;selected=None;unhealthy=False
def mounted(target):return pathlib.Path(next(m['source'] for m in config['mounts'] if m['destination']==target))
if not preflight and not page:
 if (p/'start-fails').exists():sys.exit(1)
 if (p/'start-fails-once').exists():(p/'start-fails-once').unlink();sys.exit(1)
 app=pathlib.Path(next(m['source'] for m in config['mounts'] if m['destination']=='/app'))
 if not (app/'current').exists():sys.exit(1)
 selected=os.readlink(app/'current');root=app.parent
 if (p/'fail-target').exists() and (p/'fail-target').read_text()==selected:
  (p/'database/acknowledged').write_text('candidate acknowledged write must survive rollback')
  unhealthy=True
bad_environment = (p/'fail-environment').exists() and (p/'fail-environment').read_text() in config['process']['env']
unhealthy = unhealthy or bad_environment
s.setdefault('pids',{})[name]=os.getpid();save(s)
signal.signal(signal.SIGTERM,lambda *_:sys.exit(2 if bad_environment else 0))
pathlib.Path(a[a.index('--pid-file')+1]).write_text(str(os.getpid()))
if not preflight and (p/'crash-loop').exists():time.sleep(.2);sys.exit(1)
env=dict(v.split('=',1) for v in config['process']['env'])
inside={int(k):sockets[int(v)] for k,v in (e.split('=') for e in env['FORTIS_LISTEN_FDS'].split(','))}
gate=sockets.get(int(env.get('FORTIS_ACTIVATION_FD','-1')))
checkpoint=sockets.get(int(env.get('FORTIS_DATA_BACKUP_FD','-1')))
if 'FORTIS_FIREWALL_AUDIT_FD' in env and (p/'firewall-events').is_file():
 audit=sockets[int(env['FORTIS_FIREWALL_AUDIT_FD'])]
 for event in (p/'firewall-events').read_bytes().splitlines():
  while True:
   try:audit.send(event);break
   except BlockingIOError:time.sleep(.01)

tls=None
def load_certificates(*_):
 # Like the node: one certificate per configured name, from the selected
 # generation, loaded at start and again on the reload signal.
 global tls
 current=mounted('/certificates')/'current'
 def context(kind):
  c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain(current/(kind+'.pem'),current/(kind+'.key'));return c
 address=context('ip')
 if 'FORTIS_HTTPS_DOMAIN' in env:
  name=context('domain')
  def choose(sock,server_name,_):
   if server_name==env['FORTIS_HTTPS_DOMAIN']:sock.context=name
  address.sni_callback=choose
 tls=address
 with (p/'certificate-loads').open('a') as f:f.write(os.readlink(current)+'\n')
if 'FORTIS_HTTPS_CERT_DIR' in env:
 try:load_certificates()
 except (OSError,ssl.SSLError,StopIteration):sys.exit(1)
 signal.signal(signal.SIGHUP,load_certificates)
def challenge(path):
 prefix='/.well-known/acme-challenge/'
 if not path.startswith(prefix):return 503 if page else 308,'setup'
 try:return 200,(mounted('/acme')/path[len(prefix):]).read_text()
 except (OSError,StopIteration):return 404,''
def answer(path):
 if unhealthy:return 503,'{}'
 if path=='/errorsz' and gate and (p/'hold-candidate-readiness').exists():return 503,'{}'
 if path in ('/healthz','/node-services.json') and (p/'count-probes').exists():
  with (p/'probe-calls').open('a') as calls:calls.write(path+'\n')
 if path=='/v1/networks':return (404 if env.get('FORTIS_NATIVE_NETWORK_CATALOG')=='0' else 401),'{}'
 if preflight:return 200,'{"ok":true}'
 if path=='/node-services.json':
  services=[{'name':'Network catalog','enabled':env.get('FORTIS_NATIVE_NETWORK_CATALOG')!='0'},
                                    {'name':'Price discovery','enabled':True,'id':'prices',
                                     'page':'/prices','api':'/api/v1/prices'}]
  if (p/'custom-service').exists():
   overrides=dict(item.split('=') for item in env.get('FORTIS_NODE_SERVICE_OVERRIDES','').split(',') if item)
   services.append({'name':'Market demo','id':'market-demo','enabled':
                    (p/'ignore-custom-preference').exists() or overrides.get('market-demo')!='0',
                    'description':'A service known only to this release.'})
  return 200,json.dumps({'services':services})
 if path=='/errorsz':
  records=[]
  if selected=='releases/two' and (p/'incident-kind').exists():
   kind=(p/'incident-kind').read_text()
   records=[{'origin':kind,'service':'fixture','code':'failure','identifier':'','provider':'coingecko' if kind=='third_party' else '', 'httpStatus':429 if kind=='third_party' else None,'count':3,'firstSeenMs':1,'lastSeenMs':2}]
  if records:return 200,json.dumps({'operational':{'persisted':True,'writeFailed':False,'records':records}})
  return 200,'{"operational":{"persisted":'+('false' if (p/'storage-fails').exists() else 'true')+',"writeFailed":'+('true' if (p/'write-fails').exists() else 'false')+'}}'
 if path=='/releasesz':
  if (p/'wrong-metadata').exists():return 200,'{"schemaVersion":1,"managed":true,"current":null,"candidate":null,"sequence":0}'
  return 200,(root/'deployment/public/current.json').read_text()
 if path=='/statsz':
  n=0 if (p/'no-traffic').exists() else 100
  return 200,json.dumps({'groups':[{'service':'fixture','requests':n,'errors4xx':0,'errors5xx':0,'p95Ms':10}]})
 return 200,'{"ok":true}'
def serve(listener,secure,plain_http=False):
 try:
  connection,_=listener.accept();connection.setblocking(True);connection.settimeout(2)
  if secure:connection=tls.wrap_socket(connection,server_side=True)
  data=b''
  while b'\r\n\r\n' not in data:
   more=connection.recv(4096)
   if not more:return
   data+=more
  status,body=(challenge if plain_http else answer)(data.split(b' ',2)[1].decode());body=body.encode()
  connection.sendall(b'HTTP/1.1 %d Fixture\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n'%(status,len(body))+body)
  connection.close()
 except (OSError,ssl.SSLError):pass
def serve_checkpoint():
 try:
  connection,_=checkpoint.accept()
  with connection:
   connection.settimeout(2)
   if (p/'checkpoint-busy').exists():
    connection.sendall(b'FORTIS-DATA/1 busy\n');return
   data=mounted('/data')
   primary=(data/'fortis.kv').read_bytes()
   price_log=data/'prices-v1/fortis.kv'
   prices=price_log.read_bytes() if price_log.exists() else None
   size=str(len(prices)) if prices is not None else '-'
   connection.sendall(f'FORTIS-DATA/1 {len(primary)} {size}\n'.encode()+primary+(prices or b''))
   if not (p/'checkpoint-incomplete').exists():connection.sendall(b'OK\n')
 except OSError:pass
while True:
 listeners=[sock for port,sock in inside.items() if port != (8080 if gate else 8083)]
 if gate:listeners.append(gate)
 if checkpoint:listeners.append(checkpoint)
 for ready in select.select(listeners,[],[],.05)[0]:
  if gate and ready is gate:
   if gate.recv(1)!=b'1':sys.exit(2)
   gate.close();gate=None
  elif ready is checkpoint:serve_checkpoint()
  else:serve(ready,tls is not None and ready in (inside.get(8080),inside.get(8083)),ready is inside.get(8082))
'''


@unittest.skipUnless(os.uname().sysname == 'Linux', 'Linux host controller; runs in make verify')
class NativeUpdateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory(prefix='fortis-signing-fixture-')
        cls.key = Path(cls.keys.name) / 'private.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
                        'ec_paramgen_curve:P-256', '-out', str(cls.key)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='fortis-native-update-')
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.database = self.path / 'database'
        self.database.mkdir()
        self.root = self.path / 'node'
        self.public = self.path / 'public.pem'
        subprocess.run(['openssl', 'pkey', '-in', str(self.key), '-pubout', '-out', str(self.public)],
                       check=True, capture_output=True)
        self.env_file = self.path / 'runtime.env'
        self.env_file.write_text('NODE_ENV=development\n')
        self.env_file.chmod(0o600)
        self.config = self.path / 'node.conf'
        self.config.write_text(f'''FORTIS_NATIVE_ROOT={self.root}
FORTIS_NATIVE_DATA={self.database}
FORTIS_NATIVE_ENV={self.env_file}
FORTIS_NATIVE_PUBLIC_KEY={self.public}
FORTIS_NATIVE_RUNTIME_STATE={self.path / 'runtime-state'}
FORTIS_NATIVE_PORT={self.free_port()}
FORTIS_NATIVE_REQUIRE_MOUNT=0
FORTIS_NATIVE_HEALTH_ATTEMPTS=1
FORTIS_NATIVE_PREFLIGHT=0
FORTIS_NATIVE_VERIFY_PID=0
FORTIS_NATIVE_OBSERVE_SECONDS=0
FORTIS_NATIVE_MIN_REQUESTS=0
FORTIS_NATIVE_RELEASE_STORE=
''')
        self.config.chmod(0o600)
        (self.path / 'state.json').write_text('{}')
        tools = self.path / 'tools'
        tools.mkdir()
        # The only program the controller runs is the container runtime. Every
        # other name it once ran as a command now fails loudly if it is used.
        (tools / 'crun').write_text(CRUN)
        for name in ('curl', 'openssl', 'sha256sum', 'cp', 'du', 'df', 'sync', 'chown', 'mountpoint', 'docker'):
            (tools / name).write_text(f'#!/bin/sh\ntouch "$NATIVE_FIXTURE/ran-{name}"\nexit 97\n')
        for file in tools.iterdir():
            file.chmod(0o755)
        self.environment = dict(os.environ, PATH=str(tools) + ':' + os.environ['PATH'],
                                NATIVE_FIXTURE=str(self.path))
        self.release = self.package('one')
        self.addCleanup(self.stop_keeper)

    # A program under test binds its port some time after the test chose it.
    # The kernel could give a port it had just called free to another worker or
    # to an outgoing connection. These ranges are below the ones it gives out,
    # and a worker never uses a port twice.
    first_port = 20000 + PORTS_PER_WORKER * int(os.environ.get('FORTIS_TEST_WORKER', '0'))
    unused_ports = iter(range(first_port, first_port + PORTS_PER_WORKER))

    @classmethod
    def free_port(cls):
        for port in cls.unused_ports:
            with socket.socket() as probe:
                try:
                    probe.bind(('127.0.0.1', port))
                except OSError:
                    continue
                return port
        raise RuntimeError('This worker has used all of its test ports')

    @classmethod
    def free_ports(cls, count):
        return [cls.free_port() for _ in range(count)]

    def keeper(self, request):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(str(self.root / 'keeper.sock'))
            client.sendall(request.encode() + b'\n')
            return client.makefile().readline().strip()

    def stop_keeper(self):
        try:
            self.keeper('shutdown')
        except OSError:
            return
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                self.keeper('ping')
            except OSError:
                return
            time.sleep(.05)
        self.fail('keeper did not shut down')

    def node_running(self):
        try:
            return ' running=1 ' in ' ' + self.keeper('state') + ' '
        except OSError:
            return False

    def launched(self, kind='node'):
        return json.loads((self.path / f'config-{kind}.json').read_text())

    def package(self, version, *, epoch=1, architecture=ARCHITECTURE, padding=0, machine=None, host_interface=None,
                source_commit=None, min_node_os_version=None, max_node_os_version=None):
        if min_node_os_version is not None:
            source_commit = source_commit or 'a' * 40
        manifest_format = 3 if min_node_os_version is not None else 2 if source_commit else 1
        directory = self.path / ('upload-' + version)
        directory.mkdir()
        binary = bytearray(256)
        binary[:7] = b'\x7fELF\x02\x01\x01'
        # The ELF machine number of the architecture: 62 is x86_64, 183 aarch64.
        struct.pack_into('<H', binary, 18, machine or {'x86_64': 62, 'aarch64': 183}[ARCHITECTURE])
        struct.pack_into('<H', binary, 16, 3)
        struct.pack_into('<Q', binary, 32, 64)
        struct.pack_into('<HH', binary, 54, 56, 1)
        struct.pack_into('<IIQQQQQQ', binary, 64, 0x6474e551, 6, 0, 0, 0, 0, 2097152, 16)
        binary[128:] = (version.encode() * 128)[:128].ljust(128, b'.')
        binary += os.urandom(padding)
        (directory / 'fortis-node').write_bytes(binary)
        (directory / 'manifest').write_text(
            f'format={manifest_format}\nversion={version}\narchitecture={architecture}\n'
            f'runtime=linux-musl-static-v1\nstorage_epoch={epoch}\n'
            f'sha256={hashlib.sha256(binary).hexdigest()}\nbytes={len(binary)}\n'
            + ('' if host_interface is None else f'host_interface={host_interface}\n')
            + (f'source_commit={source_commit}\nbuild_inputs_sha256={"b"*64}\n' if source_commit else '')
            + (f'min_node_os_version={min_node_os_version}\n' if min_node_os_version is not None else '')
            + (f'max_node_os_version={max_node_os_version}\n' if max_node_os_version is not None else ''))
        self.sign(directory)
        return directory

    def sign(self, directory):
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(self.key), '-out',
                        str(directory / 'manifest.sig'), str(directory / 'manifest')],
                       check=True, capture_output=True)

    def run_action(self, action, package=None, success=True, local=None, input_text=None):
        args = [str(ROOT / 'image/files/manage-native-node.sh'), str(self.config), action]
        if package:
            args.append(str(package))
        if local:
            args.append(str(local))
        result = subprocess.run(args, env=self.environment, capture_output=True, text=True,
                                timeout=20, input=input_text)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def selected(self):
        return os.readlink(self.root / 'app/current')

    def test_first_install_start_update_and_repeated_release(self):
        self.run_action('update', self.release)
        self.assertEqual(self.selected(), 'releases/one')
        self.run_action('start')
        self.run_action('update', self.release)
        two = self.package('two')
        self.run_action('update', two)
        self.assertEqual(self.selected(), 'releases/two')
        self.assertEqual(os.readlink(self.root / 'app/previous'), 'releases/one')

        self.assertEqual(len(list((self.root / 'backups').iterdir())), 2)
        config = self.launched()['config']
        self.assertTrue(config['root']['readonly'])
        self.assertTrue(config['process']['noNewPrivileges'])
        self.assertEqual(config['process']['user'], {'uid': 10001, 'gid': 10001})
        self.assertTrue(all(value == [] for value in config['process']['capabilities'].values()))
        self.assertEqual(config['linux']['resources'], {'memory': {'limit': 536870912}, 'pids': {'limit': 512}})
        self.assertNotIn('network', [entry['type'] for entry in config['linux']['namespaces']])
        # Compare the generated config against the known crun isolation policy.
        check = json.loads((ROOT / 'tests/vectors/crun-config.json').read_text())
        # The fixture records x86-64 and the generated filter uses the host architecture.
        self.assertEqual(config['linux']['seccomp']['architectures'], ['SCMP_ARCH_' + ARCHITECTURE.upper()])
        self.assertEqual(check['linux']['seccomp']['architectures'], ['SCMP_ARCH_X86_64'])
        config['linux']['seccomp']['architectures'] = check['linux']['seccomp']['architectures']
        for field in ('seccomp', 'resources', 'namespaces', 'maskedPaths', 'readonlyPaths'):
            self.assertEqual(check['linux'][field], config['linux'][field], field)
        for field in ('user', 'capabilities', 'noNewPrivileges', 'rlimits'):
            self.assertEqual(check['process'][field], config['process'][field], field)
        self.assertTrue(any(value.startswith('FORTIS_LISTEN_FDS=8080=3') for value in config['process']['env']))
        self.assertEqual(list(self.path.glob('ran-*')), [])

    def test_streamed_verification_checks_remote_elf_tables_and_last_chunk(self):
        package = self.package('streamed', padding=128 * 1024)
        path = package / 'fortis-node'
        manifest = package / 'manifest'
        binary = bytearray(path.read_bytes())
        table = 8190
        dynamic = 65520
        struct.pack_into('<Q', binary, 32, table)
        struct.pack_into('<H', binary, 56, 2)
        struct.pack_into('<IIQQQQQQ', binary, table, 0x6474e551, 6, 0, 0, 0, 0, 2097152, 16)
        struct.pack_into('<IIQQQQQQ', binary, table + 56, 2, 4, dynamic, 0, 0, 32, 32, 8)
        struct.pack_into('<QQQQ', binary, dynamic, 4, 0, 1, 0)  # DT_NEEDED in the second entry

        def write_signed():
            path.write_bytes(binary)
            fields = manifest.read_text().splitlines()
            digest = hashlib.sha256(binary).hexdigest()
            manifest.write_text('\n'.join(f'sha256={digest}' if line.startswith('sha256=') else line
                                          for line in fields) + '\n')
            self.sign(package)

        write_signed()
        result = self.run_action('update', package, success=False)
        self.assertIn('shared library or search path refused', result.stderr)
        struct.pack_into('<Q', binary, dynamic + 16, 0)  # DT_NULL
        write_signed()
        binary[-1] ^= 1
        path.write_bytes(binary)
        result = self.run_action('update', package, success=False)
        self.assertIn('executable hash mismatch', result.stderr)
        binary[-1] ^= 1
        path.write_bytes(binary)
        self.run_action('update', package)
        self.assertEqual(self.selected(), 'releases/streamed')

    def test_failed_candidate_rolls_back_without_losing_acknowledged_writes(self):
        self.run_action('update', self.release)
        two = self.package('two')
        (self.path / 'fail-target').write_text('releases/two')
        self.run_action('update', two, success=False)
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue((self.database / 'acknowledged').exists())
        self.assertFalse((self.root / 'pending').exists())

    def test_interrupted_update_recovers_previous_binary(self):
        self.run_action('update', self.release)
        two = self.package('two')
        self.run_action('update', two)
        (self.root / 'pending').write_text('releases/one\n')
        self.run_action('recover')
        self.assertEqual(self.selected(), 'releases/one')

    def test_failed_recovery_retains_journal(self):
        self.run_action('update', self.release)
        (self.root / 'pending').write_text('releases/one\n')
        (self.path / 'start-fails').touch()
        self.run_action('recover', success=False)
        self.assertTrue((self.root / 'pending').exists())

    def test_first_install_failure_stays_stopped_and_preserves_data(self):
        (self.path / 'fail-target').write_text('releases/one')
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())
        self.assertTrue((self.database / 'acknowledged').exists())

    def test_unsigned_or_corrupted_release_refused(self):
        (self.release / 'manifest.sig').unlink()
        self.run_action('update', self.release, success=False)
        self.sign(self.release)
        with (self.release / 'fortis-node').open('ab') as file:
            file.write(b'corruption')
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_unsigned_debug_install_requires_opt_in_and_remains_unverified_after_restart(self):
        self.run_action('update', self.release)
        debug = self.package('local-debug')
        (debug / 'manifest.sig').unlink()
        denied = self.run_action('update', '--unsigned', local=debug, success=False)
        self.assertIn('FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1', denied.stderr)
        original = self.config.read_text()
        self.config.write_text(original + 'FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1\n')
        self.run_action('update', debug, success=False)
        self.run_action('update', '--unsigned', local='local-debug', success=False)
        self.assertEqual(self.selected(), 'releases/one')
        binary = debug / 'fortis-node'
        executable = binary.read_bytes()
        binary.write_bytes(executable + b'changed')
        refused = self.run_action('update', '--unsigned', local=debug, success=False)
        self.assertIn('executable hash mismatch', refused.stderr)
        binary.write_bytes(executable)

        result = self.run_action('update', '--unsigned', local=debug)
        self.assertIn('Accepted unsigned debug release local-debug', result.stdout)
        self.assertEqual(self.selected(), 'releases/local-debug')
        self.run_action('stop')
        self.run_action('start')
        self.assertTrue(self.node_running())
        history = json.loads((self.root / 'deployment/public/history-0.json').read_text())
        records = [record for record in history['records'] if record['version'] == 'local-debug']
        self.assertGreaterEqual(len(records), 2)
        self.assertTrue(all(not record['signatureVerified'] for record in records))

        self.run_action('stop')
        installed = self.root / 'app/releases/local-debug/manifest'
        manifest = installed.read_bytes()
        installed.chmod(0o644)
        installed.write_bytes(manifest.replace(b'bytes=256', b'bytes=0256'))
        refused = self.run_action('start', success=False)
        self.assertIn('unsigned debug manifest changed', refused.stderr)
        installed.write_bytes(manifest)
        installed.chmod(0o444)
        self.config.write_text(original)
        self.run_action('start', success=False)
        self.assertFalse(self.node_running())
        self.config.write_text(original + 'FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1\n')
        self.run_action('start')
        self.sign(debug)
        self.run_action('update', debug, success=False)  # A signed install cannot reuse an unsigned version.
        self.run_action('update', self.release)
        self.assertEqual(self.selected(), 'releases/one')

    def test_unsigned_debug_opt_in_keeps_the_download_signature_check(self):
        self.release_store()
        self.config.write_text(self.config.read_text() + 'FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1\n')
        (self.store_tree / 'releases/one/manifest.sig').write_bytes(b'invalid')
        result = self.run_action('fetch', 'one', success=False)
        self.assertIn('release signature verification failed', result.stderr)
        self.assertEqual(self.staged(), [])
        self.assertFalse(self.node_running())

    def test_version_content_collision_refused(self):
        self.run_action('update', self.release)
        text = (self.release / 'manifest').read_text().replace('bytes=256', 'bytes=0256')
        (self.release / 'manifest').write_text(text)
        self.sign(self.release)
        self.run_action('update', self.release, success=False)
        self.assertEqual(self.selected(), 'releases/one')

    def test_incompatible_epoch_and_architecture_refused(self):
        for package in [self.package('epoch', epoch=2), self.package('other', architecture='x86_64' if ARCHITECTURE == 'aarch64' else 'aarch64'),
                        # A program for the other architecture under a manifest naming this one.
                        self.package('mislabelled', machine=62 if ARCHITECTURE == 'aarch64' else 183)]:
            self.run_action('update', package, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_existing_database_requires_audited_adoption(self):
        (self.database / 'fortis.kv').write_bytes(b'existing-data')
        self.run_action('update', self.release, success=False)
        self.assertEqual((self.database / 'fortis.kv').read_bytes(), b'existing-data')

    def test_configuration_change_applies_at_next_start(self):
        # No container outlives its process, so nothing can drift from the
        # reviewed files: every start is built from them again.
        self.run_action('update', self.release)
        self.assertIn('NODE_ENV=development', self.launched()['config']['process']['env'])
        self.env_file.write_text('NODE_ENV=production\n')
        self.run_action('stop')
        self.run_action('start')
        self.assertIn('NODE_ENV=production', self.launched()['config']['process']['env'])

    def test_candidate_preflight_is_isolated_and_removed(self):
        self.config.write_text(self.config.read_text().replace('FORTIS_NATIVE_PREFLIGHT=0', 'FORTIS_NATIVE_PREFLIGHT=1'))
        self.run_action('update', self.release)
        preflight = self.launched('preflight')
        config = preflight['config']
        self.assertIn('network', [entry['type'] for entry in config['linux']['namespaces']])
        self.assertTrue(preflight['listeners'][0].startswith('127.0.0.1:'))
        self.assertEqual(config['process']['env'], ['NODE_ENV=development', 'FORTIS_KV_DIR=/data',
                                                    'FORTIS_CA_BUNDLE_PATH=/etc/ssl/certs/ca-certificates.crt',
                                                    'FORTIS_LISTEN_FDS=8080=3'])
        mounts = {mount['destination']: mount for mount in config['mounts']}
        self.assertEqual(mounts['/data']['type'], 'tmpfs')
        self.assertEqual(mounts['/app/current']['source'], str(self.root / 'app/releases/one'))
        self.assertNotIn('/deployment', mounts)
        commands = [json.loads(line) for line in (self.path / 'commands').read_text().splitlines()]
        self.assertIn(['kill', 'fortis-node-preflight-1', 'SIGTERM'], commands)
        self.assertFalse((self.root / 'run/fortis-node-preflight-1').exists())
        self.assertTrue(self.node_running())

    def test_keeper_holds_the_port_while_the_node_is_stopped(self):
        self.run_action('update', self.release)
        address = self.launched()['listeners'][0].split(':')
        self.run_action('stop')
        self.assertFalse(self.node_running())
        with socket.create_connection((address[0], int(address[1])), timeout=2):
            pass  # Queued by the keeper's socket, not refused.
        self.stop_keeper()
        # The Unix control path disappears before the keeper's TCP listener
        # is destroyed. Wait for actual refusal, not a timeout or any OSError.
        deadline = time.monotonic() + 2
        while True:
            try:
                with socket.create_connection((address[0], int(address[1])), timeout=.5):
                    pass
            except ConnectionRefusedError:
                break
            except ConnectionResetError:
                # A handshake racing the final close can be reset. Keep
                # probing until a fresh connection is explicitly refused.
                pass
            if time.monotonic() >= deadline:
                self.fail('TCP listener remained open after keeper shutdown')
            time.sleep(.02)

    def tree(self, directory):
        """Every file and link under a folder, without the node's lock and the manifest."""
        found = {}
        for path in sorted(Path(directory).rglob('*')):
            name = path.relative_to(directory).as_posix()
            if name in ('fortis.kv.lock', 'fortis-backup.manifest'):
                continue
            found[name] = os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
        return found

    def seed_database(self):
        (self.database / 'nested').mkdir()
        (self.database / 'fortis.kv').write_bytes(os.urandom(70000))
        (self.database / 'nested/segment 1').write_bytes(b'second file')
        (self.database / 'pointer').symlink_to('nested/segment 1')

    def backup(self):
        output = self.run_action('node_backup').stdout
        return Path(output.split('Backup written: ')[1].strip())

    def test_backup_has_a_manifest_and_restarts_the_node(self):
        self.run_action('update', self.release)
        self.seed_database()
        before = self.keeper('state')
        folder = self.backup()
        self.assertTrue(self.node_running())
        self.assertNotEqual(self.keeper('state'), before)  # stopped for the copy, then started
        self.assertEqual(self.tree(folder), self.tree(self.database))
        manifest = (folder / 'fortis-backup.manifest').read_text()
        self.assertTrue(manifest.startswith('format=1\ncreated_ms='))
        self.assertIn('\nstorage_epoch=1\nrelease=one\nrelease_sha256=' +
                      hashlib.sha256((self.release / 'fortis-node').read_bytes()).hexdigest() + '\n', manifest)
        digest = hashlib.sha256((self.database / 'fortis.kv').read_bytes()).hexdigest()
        self.assertIn(f'f\t{digest}\t70000\tfortis.kv\n', manifest)
        self.assertIn('d\tnested\n', manifest)
        self.assertIn('l\tnested/segment 1\tpointer\n', manifest)
        self.assertEqual((folder / 'fortis-backup.manifest').stat().st_mode & 0o777, 0o600)

    def test_backup_before_an_update_is_restorable_too(self):
        self.run_action('update', self.release)
        self.seed_database()
        self.run_action('update', self.package('two'))
        folder = max((self.root / 'backups').iterdir(), key=lambda path: path.stat().st_mtime_ns)
        self.assertIn('release=one\n', (folder / 'fortis-backup.manifest').read_text())
        (self.database / 'fortis.kv').write_bytes(b'written by release two')
        self.run_action('restore', folder)
        self.assertEqual(len((self.database / 'fortis.kv').read_bytes()), 70000)

    def test_live_data_backup_keeps_the_pid_and_both_checkpoint_logs(self):
        self.assertEqual(self.run_action('backup-dir').stdout, f"{self.root / 'backups'}\n")
        spool = self.path / 'custom-backups'
        with self.config.open('a') as config:
            config.write(f'FORTIS_NATIVE_BACKUPS={spool}\n')
        self.run_action('update', self.release)
        self.seed_database()
        prices = self.database / 'prices-v1'
        prices.mkdir()
        (prices / 'fortis.kv').write_bytes(b'prices checkpoint')
        before = self.keeper('state')
        self.assertEqual(self.run_action('backup-dir').stdout, f'{spool}\n')
        output = self.run_action('data_backup').stdout
        folder = Path(output.split('Backup written: ')[1].strip())
        self.assertEqual(folder.parent, spool)
        self.assertEqual(self.keeper('state'), before)
        self.assertEqual(self.health()['status'], 200)
        self.assertEqual((folder / 'fortis.kv').read_bytes(), (self.database / 'fortis.kv').read_bytes())
        self.assertEqual((folder / 'prices-v1/fortis.kv').read_bytes(), b'prices checkpoint')
        self.assertFalse((folder / 'nested').exists())
        self.run_action('restore', folder)
        self.assertEqual((self.database / 'prices-v1/fortis.kv').read_bytes(), b'prices checkpoint')

    def test_incomplete_live_backup_leaves_no_staging_and_keeps_serving(self):
        self.run_action('update', self.release)
        self.seed_database()
        (self.path / 'checkpoint-incomplete').touch()
        before = self.keeper('state')
        existing = set((self.root / 'backups').iterdir())
        refused = self.run_action('data_backup', success=False)
        self.assertIn('online checkpoint unavailable or incomplete', refused.stderr)
        self.assertEqual(self.keeper('state'), before)
        self.assertEqual(set((self.root / 'backups').iterdir()), existing)

    def test_restore_round_trip_keeps_the_replaced_database(self):
        self.run_action('update', self.release)
        self.seed_database()
        original = self.tree(self.database)
        # As if copied in from another machine: the folder is moved elsewhere.
        folder = self.path / 'carried-backup'
        shutil.move(str(self.backup()), folder)
        (self.database / 'fortis.kv').write_bytes(b'later, unwanted state')
        (self.database / 'nested/segment 1').unlink()
        (self.database / 'added').write_bytes(b'x')
        changed = self.tree(self.database)
        result = self.run_action('restore', folder)
        self.assertEqual(self.tree(self.database), original)
        self.assertTrue(self.node_running())
        kept = Path(result.stdout.split('the previous database is kept in ')[1].strip())
        self.assertTrue(kept.name.endswith('-before-restore'))
        self.assertEqual(self.tree(kept), changed)
        # The database that was replaced is itself a restorable backup.
        self.run_action('restore', kept)
        self.assertEqual(self.tree(self.database), changed)

    def test_damaged_or_foreign_backups_are_refused_before_anything_is_touched(self):
        self.run_action('update', self.release)
        self.seed_database()
        good = self.backup()
        current, state = self.tree(self.database), self.keeper('state')

        def attempt(name, damage):
            folder = self.path / name
            shutil.copytree(good, folder, symlinks=True)
            damage(folder)
            with self.subTest(damage=name):
                self.run_action('restore', folder, success=False)
                self.assertEqual(self.tree(self.database), current)
                self.assertEqual(self.keeper('state'), state)  # never stopped

        def rewrite(change):
            def apply(folder):
                manifest = folder / 'fortis-backup.manifest'
                manifest.chmod(0o600)
                manifest.write_text(change(manifest.read_text()))
            return apply

        attempt('changed-file', lambda folder: (folder / 'fortis.kv').write_bytes(os.urandom(70000)))
        attempt('missing-file', lambda folder: (folder / 'nested/segment 1').unlink())
        attempt('extra-file', lambda folder: (folder / 'planted').write_bytes(b'x'))
        attempt('no-manifest', lambda folder: (folder / 'fortis-backup.manifest').unlink())
        attempt('special-file', lambda folder: os.mkfifo(folder / 'pipe'))
        attempt('truncated-manifest', rewrite(lambda text: text[:len(text) // 2]))
        attempt('other-format', rewrite(lambda text: text.replace('format=1', 'format=2', 1)))
        attempt('other-storage', rewrite(lambda text: text.replace('storage_epoch=1', 'storage_epoch=2', 1)))
        attempt('path-leaves-backup', rewrite(lambda text: text + 'd\t../outside\n'))
        attempt('absolute-path', rewrite(lambda text: text + 'd\t/etc\n'))
        attempt('listed-twice', rewrite(lambda text: text + 'd\tnested\n'))
        attempt('wrong-total', rewrite(lambda text: text.replace('\nbytes=', '\nbytes=9', 1)))

        def escaping_link(folder):
            (folder / 'pointer').unlink()
            (folder / 'pointer').symlink_to('/etc/passwd')
        attempt('link-leaves-backup', escaping_link)
        self.run_action('restore', self.path / 'does-not-exist', success=False)
        self.run_action('restore', self.database, success=False)
        self.assertEqual(self.tree(self.database), current)

    def test_restore_that_does_not_come_up_puts_the_previous_database_back(self):
        self.run_action('update', self.release)
        self.seed_database()
        folder = self.backup()
        (self.database / 'fortis.kv').write_bytes(b'state that must survive a failed restore')
        current = self.tree(self.database)
        (self.path / 'start-fails-once').touch()
        result = self.run_action('restore', folder, success=False)
        self.assertIn('the previous database was put back', result.stderr)
        self.assertEqual(self.tree(self.database), current)
        self.assertTrue(self.node_running())
        self.assertEqual([path.name for path in (self.root / 'backups').iterdir() if 'before-restore' in path.name], [])

    def test_backup_refused_before_anything_is_installed(self):
        self.run_action('backup', success=False)
        self.assertFalse(self.node_running())

    def release_store(self, *, automatic=False, delay=0, layout='tree', **publishing):
        """A store on loopback holding release 'one', and a host configured to read it.

        The operator's commands are tested with automatic updates off; with
        `automatic`, the host installs by itself after at most `delay` seconds."""
        self.path.chmod(0o755)  # the unprivileged fetch process must reach its own state
        self.store_folder = self.path / 'store'
        self.store_folder.mkdir()
        # A store holds one tree per processor architecture; a host reads its own.
        self.store_tree = self.store_folder / ARCHITECTURE
        self.store_layout = layout
        self.publish(self.release, **publishing)
        tls = self.path / 'store-tls'
        tls.mkdir()
        ca, certificate, key, _ = create_certificates(tls, 'IP:127.0.0.1')
        self.store_certificate, self.store_key = certificate, key
        self.store = Store(self.store_folder, certificate, key)
        self.addCleanup(self.store.close)
        address = self.store.url if layout == 'tree' else 'flat:' + self.store.url
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_TLS_CA={ca}\nFORTIS_NATIVE_RELEASE_STORE={address}\n'
                       f'FORTIS_NATIVE_RELEASE_STORE_LOOPBACK=1\nFORTIS_NATIVE_FETCH_STATE={self.path / "fetch-state"}\n'
                       f'FORTIS_NATIVE_AUTO_UPDATE={int(automatic)}\nFORTIS_NATIVE_UPDATE_DELAY_SECONDS={delay}\n')

    def publish(self, release, **options):
        return publish_release.publish(self.store_folder, release, self.key, layout=self.store_layout, **options)

    def staged(self):
        folder = self.root / 'staged'
        return sorted(path.name for path in folder.iterdir()) if folder.exists() else []

    def test_update_from_commit_checks_signed_provenance(self):
        self.release_store()
        commit = 'a' * 40
        version = 'commit-' + commit
        self.publish(self.package(version, source_commit=commit))
        self.publish(self.package('commit-' + 'c' * 40, source_commit='d' * 40))
        self.run_action('update-commit', commit)
        self.assertEqual(self.selected(), 'releases/' + version)
        self.assertIn('does not match the requested source commit',
                      self.run_action('update', 'commit:' + 'c' * 40, success=False).stderr)
        self.assertEqual(self.staged(), [version])
        self.assertEqual(self.selected(), 'releases/' + version)
        self.assertIn('full 40-character', self.run_action('update-commit', 'aaaa', success=False).stderr)
        local = self.package('manually-signed', source_commit='e' * 40)
        self.run_action('update-commit', 'e' * 40, local=local)
        self.assertEqual(self.selected(), 'releases/manually-signed')

    def test_fetch_stages_and_update_installs_by_version(self):
        self.release_store()
        listing = self.run_action('releases').stdout
        self.assertIn('Release index 1, 1 release(s)', listing)
        self.assertIn('one', listing)
        self.assertIn('Staged release one', self.run_action('fetch', 'one').stdout)
        # Staged is not installed: nothing runs until the operator says so.
        self.assertEqual(self.staged(), ['one'])
        self.assertFalse((self.root / 'app/current').exists())
        self.assertFalse(self.node_running())
        self.assertEqual((self.root / 'staged/one').stat().st_mode & 0o777, 0o700)
        self.run_action('update', 'one')
        self.assertEqual(self.selected(), 'releases/one')
        publish_release.publish(self.store_folder, self.package('two'), self.key)
        listing = self.run_action('releases').stdout
        self.assertIn('Release index 2, 2 release(s)', listing)
        self.assertIn('one  (running)  (staged)', listing)
        self.run_action('fetch', 'two')
        self.run_action('update', 'two')
        self.assertEqual(self.selected(), 'releases/two')

    def test_large_release_is_fetched_in_ranges(self):
        self.release_store()
        large = self.package('large', padding=5 * 1024 * 1024 + 123)
        publish_release.publish(self.store_folder, large, self.key)
        self.run_action('fetch', 'large')
        self.assertEqual((self.root / 'staged/large/fortis-node').read_bytes(), (large / 'fortis-node').read_bytes())
        ranges = [header for path, header in self.store.requests if path == f'/{ARCHITECTURE}/releases/large/fortis-node']
        self.assertEqual(ranges, ['bytes=0-2097151', 'bytes=2097152-4194303', 'bytes=4194304-5243258'])

    def test_tampered_truncated_or_swapped_download_is_discarded(self):
        self.release_store()
        self.run_action('fetch', 'one')
        self.run_action('update', 'one')
        two = self.package('two')
        publish_release.publish(self.store_folder, two, self.key)
        published = self.store_tree / 'releases/two'

        def refused(reason):
            with self.subTest(reason=reason):
                self.run_action('fetch', 'two', success=False)
                self.assertEqual(self.staged(), ['one'])
                self.assertEqual(self.selected(), 'releases/one')
                self.assertTrue(self.node_running())

        binary = bytearray((published / 'fortis-node').read_bytes())
        binary[200] ^= 1
        (published / 'fortis-node').write_bytes(binary)
        refused('one bit changed in the executable')
        (published / 'fortis-node').write_bytes((two / 'fortis-node').read_bytes())
        self.store.truncate[f'/{ARCHITECTURE}/releases/two/fortis-node'] = 10
        refused('download cut short')
        self.store.truncate.clear()
        # Another release, correctly signed, served under this version's name.
        other = self.package('other')
        for name in ('fortis-node', 'manifest', 'manifest.sig'):
            shutil.copyfile(other / name, published / name)
        refused('a different signed release under this name')
        for name in ('fortis-node', 'manifest', 'manifest.sig'):
            shutil.copyfile(two / name, published / name)
        (published / 'manifest.sig').write_bytes(b'not a signature')
        refused('manifest signature replaced')
        shutil.copyfile(two / 'manifest.sig', published / 'manifest.sig')
        self.run_action('fetch', 'two')
        self.assertEqual(self.staged(), ['one', 'two'])
        self.run_action('fetch', 'never-published', success=False)

    def test_index_must_be_signed_and_never_go_backwards(self):
        self.release_store()
        first = [(self.store_tree / name).read_bytes() for name in ('index', 'index.sig')]
        publish_release.publish(self.store_folder, self.package('two'), self.key)
        self.assertIn('Release index 2', self.run_action('releases').stdout)
        second = [(self.store_tree / name).read_bytes() for name in ('index', 'index.sig')]

        def serve(index, signature):
            (self.store_tree / 'index').write_bytes(index)
            (self.store_tree / 'index.sig').write_bytes(signature)

        # An earlier, correctly signed index: hides release two.
        serve(*first)
        result = self.run_action('releases', success=False)
        self.assertIn('older index', result.stderr)
        self.run_action('fetch', 'one', success=False)
        # The same sequence with other content, correctly signed.
        forged = second[0].replace(b'published_ms=', b'published_ms=1')
        (self.path / 'forged').write_bytes(forged)
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(self.key), '-out', str(self.path / 'forged.sig'),
                        str(self.path / 'forged')], check=True, capture_output=True)
        serve(forged, (self.path / 'forged.sig').read_bytes())
        self.assertIn('different index', self.run_action('releases', success=False).stderr)
        # Changed after signing, or signed by a stranger.
        serve(second[0] + b'release\tevil\t' + b'0' * 64 + b'\t100\n', second[1])
        self.assertIn('signature', self.run_action('releases', success=False).stderr)
        stranger = self.path / 'stranger.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-out', str(stranger)], check=True, capture_output=True)
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(stranger), '-out', str(self.path / 'stranger.sig'),
                        str(self.store_tree / 'index')], check=True, capture_output=True)
        serve(second[0], (self.path / 'stranger.sig').read_bytes())
        self.assertIn('signature', self.run_action('releases', success=False).stderr)
        # The honest index is accepted again, and nothing was staged meanwhile.
        serve(*second)
        self.assertIn('Release index 2', self.run_action('releases').stdout)
        self.assertEqual(self.staged(), [])

    def test_recovery_key_can_sign_when_installed(self):
        self.release_store()
        recovery = self.path / 'recovery.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-out', str(recovery)], check=True, capture_output=True)
        public = self.path / 'recovery-public.pem'
        subprocess.run(['openssl', 'pkey', '-in', str(recovery), '-pubout', '-out', str(public)],
                       check=True, capture_output=True)
        # The release key is lost: the next release and index are signed by the recovery key.
        two = self.package('two')
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(recovery), '-out', str(two / 'manifest.sig'),
                        str(two / 'manifest')], check=True, capture_output=True)
        publish_release.publish(self.store_folder, two, recovery)
        self.run_action('releases', success=False)   # this host does not know that key yet
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_RECOVERY_KEY={public}\n')
        self.assertIn('Release index 2', self.run_action('releases').stdout)
        self.run_action('fetch', 'two')
        self.run_action('update', 'two')
        self.assertEqual(self.selected(), 'releases/two')

    def test_unreachable_store_changes_nothing(self):
        self.release_store()
        self.run_action('fetch', 'one')
        self.run_action('update', 'one')
        state = self.keeper('state')
        self.store.close()
        result = self.run_action('releases', success=False)
        self.assertIn('release store unreachable', result.stderr)
        self.run_action('fetch', 'one', success=False)
        self.assertEqual(self.keeper('state'), state)
        self.assertEqual(self.staged(), ['one'])

    def test_no_store_configured_is_said_plainly(self):
        self.assertIn('no release store is configured', self.run_action('releases', success=False).stderr)

    def published(self, name):
        return (self.root / 'deployment/public' / name).read_text()

    def health(self):
        return json.loads(self.published('health.json'))

    def test_pages_say_what_the_host_is_doing(self):
        # Nothing installed yet: a supervisor tick still writes the pages.
        self.run_action('tick')
        report = self.health()
        self.assertEqual((report['schemaVersion'], report['status'], report['healthy']), (1, 503, False))
        self.assertIn(report['orchestrator']['runsIn'], ('machine', 'container'))
        self.assertEqual(report['node'], {'state': 'not-installed', 'checks': []})
        self.assertIn('This host is being set up', self.published('index.html'))
        self.assertIn('http-equiv="refresh"', self.published('index.html'))
        self.assertTrue(self.published('health.status').startswith('503 '))

        self.run_action('update', self.release)
        report = self.health()
        self.assertEqual((report['status'], report['healthy'], report['node']['state']), (200, True, 'serving'))
        self.assertEqual(report['node']['version'], 'one')
        self.assertEqual(report['node']['sha256'], hashlib.sha256((self.release / 'fortis-node').read_bytes()).hexdigest())
        self.assertEqual([check['name'] for check in report['orchestrator']['checks']], ['Orchestrator', 'Disk', 'Backups'])
        self.assertTrue(all(check['state'] == 'healthy' for check in report['orchestrator']['checks'] + report['node']['checks']))
        page = self.published('index.html')
        self.assertIn('The node is running', page)
        self.assertNotIn('http-equiv="refresh"', page)
        self.assertIn('href="https://blockchain.fortisnet.io/"', page)
        self.assertEqual(json.loads(self.published('node.json'))['services'], [
            {'name': 'Network catalog', 'enabled': True, 'id': 'networks', 'page': '/networks', 'api': ''},
            {'name': 'Price discovery', 'enabled': True, 'id': 'prices',
             'page': '/prices', 'api': '/api/v1/prices'}])
        self.assertIn('<a class="service" href="/prices">', page)
        self.assertIn('<a class="service" href="/networks"><span class="dot ok" aria-hidden="true"></span>'
                      '<div><strong>Network catalog</strong>', page)
        # /health as a page sends the browser to the first page; the report itself is /health.json.
        self.assertIn('<meta http-equiv="refresh" content="0; url=/">', self.published('health.html'))
        written = int(self.published('health.status').split()[1])
        self.assertLess(abs(written - time.time() * 1000), 30000)
        # One self-contained file: nothing fetched from elsewhere, and one short
        # inline script, the copy buttons', with no source of its own.
        self.assertEqual(page.count('<script'), 1)
        self.assertIn('<script>\n/* The page\'s one script', page)
        for forbidden in ('<script src', 'src="/', 'src="http', "url('/", 'url(/'):
            self.assertNotIn(forbidden, page)
        self.assertLess(len(page), 512 * 1024)
        # `status` prints the same report for the operator.
        self.assertIn('"schemaVersion":1', self.run_action('status').stdout)

        self.run_action('stop')
        report = self.health()
        self.assertEqual((report['status'], report['node']['state']), (503, 'stopped'))
        self.assertEqual(report['node']['checks'][0]['state'], 'failing')
        page = self.published('index.html')
        self.assertIn('The node is stopped', page)
        self.assertIn('Service report unavailable.', page)
        self.assertEqual(json.loads(self.published('node.json'))['services'], [])

    def test_pages_show_the_public_identity(self):
        # The key service publishes the public part of the identity; the pages show it.
        keys = self.path / 'keys'
        keys.mkdir()
        with open(self.config, 'a') as config:
            config.write(f'FORTIS_NATIVE_KEYS_STATE={keys}\n')
        self.run_action('tick')
        unknown = {'did': None, 'machine': None}
        self.assertEqual(self.health()['identity'], unknown)
        self.assertEqual(json.loads(self.published('node.json'))['identity'], unknown)
        self.assertIn('Not created yet', self.published('index.html'))
        # The foot of the left column also names the Node OS and since when the node runs.
        host_version = html.escape(self.node_report()['host']['nodeOsVersion'])
        for page in ('index.html',):
            self.assertIn(f'<dt>Node OS</dt><dd>{host_version}</dd>', self.published(page))
            self.assertIn('<dt>Running since</dt><dd>Not running</dd>', self.published(page))
            self.assertIn('<dt>Node release</dt><dd>None installed</dd>', self.published(page))
            self.assertIn('<ul class="tags" aria-label="This machine"><li>', self.published(page))
            # The node's state as one attribute, with a dot coloured as the state is.
            self.assertIn('<dt>Status</dt><dd role="status"><span class="dot wait" aria-hidden="true"></span>'
                          'This host is being set up', self.published(page))

        did, machine = 'did:fortis:pq2:' + 'ab' * 64, 'cd' * 16
        (keys / 'identity.public').write_text(f'did={did}\nmachine={machine}\n')
        self.run_action('tick')
        known = {'did': did, 'machine': machine}
        self.assertEqual(self.health()['identity'], known)
        self.assertEqual(json.loads(self.published('node.json'))['identity'], known)
        for page in ('index.html',):
            self.assertIn(f'<code class="did">{did}</code>', self.published(page))
            self.assertIn(f'<code class="did">{machine}</code>', self.published(page))
        # An identity is never shown from a file that is not exactly two well-formed values.
        for bad in (f'did=did:fortis:pq2:{"AB" * 64}\nmachine={machine}\n',
                    f'did={did}\nmachine={machine}\nextra=1\n',
                    f'did={did}<script>\nmachine={machine}\n',
                    f'did=did:fortis:pq1:{"ab" * 64}\nmachine={machine}\n',
                    'x' * 600):
            (keys / 'identity.public').write_text(bad)
            self.run_action('tick')
            self.assertEqual(self.health()['identity'], unknown, bad)
            # Only the page's own script: nothing from the file gets in.
            self.assertEqual(self.published('index.html').count('<script'), 1)

    def test_retired_tunnel_cannot_be_reactivated(self):
        self.env_file.write_text('NODE_ENV=development\nFORTIS_WIREGUARD_SOCKET=/run/legacy.sock\n')
        self.run_action('update', self.release)
        config = self.launched()['config']
        self.assertFalse(any(item.startswith('FORTIS_WIREGUARD_SOCKET=') for item in config['process']['env']))
        self.assertFalse(any('wireguard' in mount['destination'] for mount in config['mounts']))
        self.run_action('wireguard', 'on', success=False)
        self.run_action('service', 'on', local='wireguard', success=False)
        self.assertNotIn('wireguard', self.published('node.json').lower())
        self.assertFalse((self.root / 'deployment/public/wireguard.json').exists())

    def test_pages_list_the_node_services(self):
        # The host's environment deliberately disagrees with the node's report.
        self.env_file.write_text('NODE_ENV=development\nFORTIS_NATIVE_NEWS_CANARY=1\nFORTIS_NATIVE_AI_CANARY=0\n'
                                 'FORTIS_NATIVE_PRICE_ROUTE_CANARY=0\nPROVIDER_API_KEY=secret-provider-key-123\n')
        self.run_action('tick')
        self.assertEqual(json.loads(self.published('node.json'))['services'], [])
        self.assertIn('Service report unavailable.', self.published('index.html'))
        self.run_action('update', self.release)
        services = {s['name']: s['enabled'] for s in json.loads(self.published('node.json'))['services']}
        self.assertEqual(services, {'Price discovery': True, 'Network catalog': True})
        self.assertIn('2 OF 2 ENABLED', self.published('index.html'))
        for name in ('index.html', 'health.html', 'health.json', 'node.json'):
            self.assertNotIn('secret-provider-key-123', self.published(name))
            self.assertNotIn('FORTIS_NATIVE_NEWS_CANARY', self.published(name))

    def test_operator_switches_network_service_and_node_reports_it(self):
        original = 'NODE_ENV=development\nFORTIS_NATIVE_NETWORK_CATALOG=0\n'
        self.env_file.write_text(original)
        self.run_action('update', self.release)
        self.assertIn('FORTIS_NODE_SERVICE_OVERRIDES=networks=0', self.launched()['config']['process']['env'])
        for mode, enabled in [('on', True), ('off', False)]:
            self.run_action('service', mode, local='networks')
            self.assertEqual(self.env_file.read_text(), original)
            launch = self.launched()['config']['process']['env']
            self.assertIn(f'FORTIS_NODE_SERVICE_OVERRIDES=networks={int(enabled)}', launch)
            self.assertIn(f'FORTIS_NATIVE_NETWORK_CATALOG={int(enabled)}', launch)
            self.assertEqual(self.health()['status'], 200)
            service = next(row for row in self.node_report()['services'] if row['id'] == 'networks')
            self.assertEqual(service['enabled'], enabled)

    def test_service_report_controls_new_ids_and_failed_changes_roll_back(self):
        (self.path / 'custom-service').touch()
        self.run_action('update', self.release)
        self.assertIn('A service known only to this release.', self.published('index.html'))
        self.run_action('service', 'off', local='market-demo')
        file = self.root / 'operator-node.env'
        previous = file.read_text()
        self.assertIn('market-demo=0', previous)
        self.run_action('update', self.package('two'))
        self.assertIn('FORTIS_NODE_SERVICE_OVERRIDES=market-demo=0', self.launched()['config']['process']['env'])
        self.run_action('service', 'on', local='market-demo')
        previous = file.read_text()
        (self.path / 'ignore-custom-preference').touch()
        failed = self.run_action('service', 'off', local='market-demo', success=False)
        self.assertIn('previous settings restored', failed.stderr)
        self.assertEqual(file.read_text(), previous)
        self.assertEqual(self.health()['status'], 200)
        self.run_action('service', 'off', local='missing-service', success=False)
        self.assertEqual(file.read_text(), previous)

    def test_prices_warm_list_persists_and_restarts_only_on_change(self):
        commands = self.run_action('prices', 'list').stdout.splitlines()
        self.assertEqual(len(commands), 16)
        self.assertIn('bitcoin', commands)
        for invalid in ('USD', '-bitcoin', 'bitcoin,ethereum'):
            self.run_action('prices', 'add', local=invalid, success=False)
        self.run_action('prices', 'remove', local='bitcoin')
        self.assertFalse(self.node_running())
        self.run_action('update', self.release)
        self.assertEqual(self.run_action('prices', 'list').stdout.splitlines(), commands[1:])
        self.run_action('prices', 'add', local='usd-coin')
        expected = commands[1:] + ['usd-coin']
        self.assertIn('FORTIS_PRICE_WARM_COINS=' + ','.join(expected), self.launched()['config']['process']['env'])
        first_pid = self.keeper('state')
        self.run_action('prices', 'add', local='usd-coin')
        self.run_action('prices', 'remove', local='bitcoin')
        self.assertEqual(self.keeper('state'), first_pid)
        self.run_action('update', self.package('two'))
        self.assertEqual(self.run_action('prices', 'list').stdout.splitlines(), expected)
        self.assertIn('FORTIS_PRICE_WARM_COINS=' + ','.join(expected), self.launched()['config']['process']['env'])

    def test_empty_prices_warm_list_overrides_first_boot_selection(self):
        with self.env_file.open('a') as env:
            env.write('FORTIS_PRICE_WARM_COINS=bitcoin\n')
        self.assertEqual(self.run_action('prices', 'list').stdout, 'bitcoin\n')
        self.run_action('prices', 'remove', local='bitcoin')
        self.assertEqual(self.run_action('prices', 'list').stdout, '')
        self.run_action('update', self.release)
        self.assertIn('FORTIS_PRICE_WARM_COINS=', self.launched()['config']['process']['env'])

    def test_operator_environment_persists_through_node_update_and_restart(self):
        self.env_file.write_text('NODE_ENV=development\nCOINGECKO_TIER=demo\n')
        setting = 'COINGECKO_API_KEY'
        value = "fixture'key=123"
        saved = self.run_action('env', 'set', local=setting, input_text=value + '\n')
        self.assertIn('saved for the next start', saved.stdout)
        self.assertNotIn(value, saved.stdout + saved.stderr)
        self.assertFalse(self.node_running())
        self.assertEqual((self.root / 'operator-node.env').stat().st_mode & 0o777, 0o600)
        self.assertIn(setting, self.run_action('env', 'list').stdout.splitlines())
        self.assertNotIn(value, self.run_action('env', 'list').stdout)
        self.assertEqual(self.run_action('env', 'get', local=setting).stdout, value + '\n')
        self.run_action('update', self.release)
        self.assertIn(f'{setting}={value}', self.launched()['config']['process']['env'])
        first_pid = self.keeper('state')
        self.run_action('env', 'set', local='COINGECKO_TIER', input_text='pro\n')
        self.assertNotEqual(self.keeper('state'), first_pid)
        self.assertIn('COINGECKO_TIER=pro', self.launched()['config']['process']['env'])
        self.run_action('env', 'set', local='COINGECKO_TIER', input_text='pro\n')
        self.run_action('update', self.package('two'))
        self.assertIn(f'{setting}={value}', self.launched()['config']['process']['env'])
        self.assertIn('COINGECKO_TIER=pro', self.launched()['config']['process']['env'])
        self.run_action('env', 'unset', local='COINGECKO_TIER')
        self.assertIn('COINGECKO_TIER=demo', self.launched()['config']['process']['env'])
        self.run_action('env', 'unset', local=setting)
        self.run_action('env', 'get', local=setting, success=False)
        for filename in ('index.html', 'health.json', 'node.json'):
            self.assertNotIn(value, self.published(filename))
            self.assertNotIn(setting, self.published(filename))

    def test_operator_environment_rejects_runtime_fields_and_malformed_values(self):
        for name in ('FORTIS_LISTEN_FDS', 'FORTIS_HTTPS_IP', 'FORTIS_NATIVE_NETWORK_CATALOG',
                     'FORTIS_KEYS_FD', 'LD_PRELOAD', 'INVALID=NAME'):
            self.run_action('env', 'set', local=name, input_text='value\n', success=False)
        for value in ('one\ntwo\n', 'nul\x00byte\n', 'cr\r\n', 'a' * 4097 + '\n'):
            self.run_action('env', 'set', local='COINGECKO_API_KEY', input_text=value, success=False)
        self.assertFalse((self.root / 'operator-node.env').exists())

    def test_operator_environment_rolls_back_an_unhealthy_restart(self):
        self.run_action('env', 'set', local='COINGECKO_TIER', input_text='demo\n')
        self.run_action('update', self.release)
        (self.path / 'fail-environment').write_text('COINGECKO_TIER=pro')
        rejected = self.run_action('env', 'set', local='COINGECKO_TIER', input_text='pro\n', success=False)
        self.assertIn('previous settings restored', rejected.stderr)
        self.assertTrue(self.node_running())
        self.assertIn('COINGECKO_TIER=demo', self.launched()['config']['process']['env'])
        self.assertFalse((self.root / 'operator-node.env.rollback').exists())

    def test_interrupted_environment_change_can_be_recovered(self):
        self.run_action('env', 'set', local='COINGECKO_TIER', input_text='demo\n')
        self.run_action('update', self.release)
        self.run_action('stop')
        store = self.root / 'operator-node.env'
        journal = self.root / 'operator-node.env.rollback'
        journal.write_bytes(store.read_bytes())
        journal.chmod(0o600)
        store.write_text('COINGECKO_TIER="pro"\n')
        self.run_action('recover')
        self.assertTrue(self.node_running())
        self.assertIn('COINGECKO_TIER=demo', self.launched()['config']['process']['env'])
        self.assertFalse(journal.exists())

    def test_firewall_masks_public_peers_and_pages_private_requests(self):
        peer = "192.0.2.123"
        path = self.root / "deployment/public"
        events = [f"{peer} GET 200 /v1/networks/:network" for _ in range(270)]
        events += ["198.51.100.23 GET 429 /v1/prices", f"{peer} GET 200 /unsafe?private=fixture-secret", "@stats 7 2 3"]
        (self.path / "firewall-events").write_text("\n".join(events) + "\n")

        # Keep startup and snapshot polling within one 15-minute firewall window.
        observation_timeout = 12
        window_seconds = 15 * 60
        until_rollover = window_seconds - time.time() % window_seconds
        if until_rollover <= 20 + observation_timeout:
            time.sleep(until_rollover + .1)

        self.run_action("update", self.release)
        self.assertIn("FORTIS_FIREWALL_AUDIT_STATS=1", self.launched()["config"]["process"]["env"])
        deadline = time.monotonic() + observation_timeout
        while time.monotonic() < deadline:
            report = json.loads(self.keeper("firewall").removeprefix("ok "))
            if report["retained"] == 271 and (path / "firewall.json").exists():
                public = json.loads((path / "firewall.json").read_text())
                if public["requestsObserved"] == 271 and public["nodeCountersAvailable"]:
                    break
            time.sleep(.1)
        else:
            self.fail("firewall observations were not published")
        self.assertEqual(report["rejectedAuditEvents"], 1)
        self.assertEqual(public["http429Or503"], 1)
        self.assertEqual(public["auditDropsSinceKeeperStart"], 7)
        self.assertEqual(public["early429SinceKeeperStart"], 2)
        self.assertEqual(public["early503SinceKeeperStart"], 3)
        self.assertEqual(len(public["sources"]), 1)
        self.assertRegex(public["sources"][0]["sourceHash"], r"^[a-f0-9]{24}$")
        for file in ("firewall.html", "firewall.json", "firewall-kernel.json"):
            body = (path / file).read_text()
            for private in (peer, "198.51.100.23", "fixture-secret", "/v1/networks/:network"):
                self.assertNotIn(private, body)
        first = json.loads(self.keeper(f"firewall {peer}").removeprefix("ok "))
        self.assertEqual(len(first["requests"]), 256)
        self.assertGreater(first["nextBefore"], 0)
        end = json.loads(self.keeper(f"firewall {peer} {first['nextBefore']}").removeprefix("ok "))
        self.assertEqual(len(end["requests"]), 14)
        self.assertEqual(end["nextBefore"], 0)
        self.assertEqual(first["requests"][0]["route"], "/v1/networks/:network")
        self.assertIn("invalid IP address", self.keeper("firewall invalid"))
        if os.geteuid() == 0:
            self.assertEqual(json.loads(self.run_action("firewall", peer).stdout)["address"], peer)

    def test_supervisor_refreshes_health_without_refetching_dashboard_details(self):
        self.run_action('update', self.release)
        (self.path / 'count-probes').touch()
        calls = self.path / 'probe-calls'
        supervisor = subprocess.Popen([str(ROOT / 'image/files/manage-native-node.sh'),
                                       str(self.config), 'supervise'], env=self.environment,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            def wait_for_calls(path, count):
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and supervisor.poll() is None:
                    lines = calls.read_text().splitlines() if calls.exists() else []
                    if lines.count(path) >= count:
                        return lines
                    time.sleep(.05)
                self.fail(f'expected {count} supervisor requests for {path}')

            recent = wait_for_calls('/healthz', 3)
            self.assertEqual(recent.count('/node-services.json'), 1)
            before = self.published('health.json')
            (self.root / 'backups' / '1893456000000-fixture').mkdir()
            wait_for_calls('/healthz', 5)
            self.assertNotIn('1 January 2030', before)
            self.assertIn('1 January 2030', self.published('health.json'))
            self.assertEqual(calls.read_text().splitlines().count('/node-services.json'), 1)
            self.assertIn('running=0', self.keeper('stop 1'))
            wait_for_calls('/node-services.json', 2)
        finally:
            supervisor.terminate()
            supervisor.wait(timeout=15)

    def test_paused_firewall_writer_leaves_keeper_responsive(self):
        self.run_action('update', self.release)
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(self.root / 'keeper.sock'))
            keeper, _, _ = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            client.sendall(b'ping\n')
            client.recv(256)
        children = (Path('/proc') / str(keeper) / 'task' / str(keeper) / 'children').read_text().split()
        node = json.loads((self.path / 'state.json').read_text())['pids']['fortis-node']
        writer, = set(map(int, children)) - {node}
        path = self.root / 'deployment/public/firewall.json'

        def await_snapshot(previous=None):
            deadline = time.monotonic() + 7
            while time.monotonic() < deadline:
                if path.exists():
                    observed = json.loads(path.read_text())['observedAtMs']
                    if observed != previous:
                        return observed
                time.sleep(.05)
            self.fail('firewall snapshot did not advance')

        await_snapshot()
        os.kill(writer, signal.SIGSTOP)
        try:
            before = json.loads(path.read_text())['observedAtMs']
            time.sleep(5.2)
            self.assertTrue(self.node_running())
            self.assertTrue(self.keeper('firewall').startswith('ok '))
            self.assertEqual(json.loads(path.read_text())['observedAtMs'], before)
        finally:
            os.kill(writer, signal.SIGCONT)
        await_snapshot(before)

    def test_console_shows_what_the_first_page_shows(self):
        # Before the orchestrator has published anything, the console says so.
        self.assertIn('not published yet', self.run_action('console', 'snapshot').stdout)
        self.run_action('update', self.release)
        text = self.run_action('console', 'snapshot').stdout
        for screen in ('== Overview ==', '== Services ==', '== Releases ==', '== Health ==', '== Identity =='):
            self.assertIn(screen, text)
        self.assertIn('The node is running', text)
        self.assertIn('Healthy', text)
        self.assertIn('NODE RELEASE    one', text)
        self.assertIn('[on ] Network catalog', text)
        self.assertIn('DID             Not created yet', text)
        self.assertNotIn('\x1b[', text)   # plain text without a terminal
        # The command itself: with no arguments the console, and a list of every command.
        listed = subprocess.run(['sh', str(ROOT / 'image/files/fortis'), 'help'], capture_output=True, text=True)
        self.assertEqual(listed.returncode, 0)
        for command in ('fortis status', 'fortis fetch VERSION', 'fortis update VERSION', 'fortis node_backup',
                        'fortis data_backup', 'fortis ip add ADDRESS',
                        'fortis console snapshot'):
            self.assertIn(command, listed.stdout)

    def open_console(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 13, 60, 0, 0))
        process = subprocess.Popen([str(ROOT / 'image/files/manage-native-node.sh'), str(self.config), 'console'],
                                   stdin=slave, stdout=slave, stderr=slave,
                                   env={**self.environment, 'NO_COLOR': '1'})
        pending = b''

        def expect(expected):
            nonlocal pending
            deadline = time.monotonic() + 10
            while expected not in pending:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([master], [], [], left)[0]:
                    self.fail(f'console did not show {expected!r}: {pending[-1600:]!r}')
                pending += os.read(master, 8192)
            before, pending = pending.split(expected, 1)
            return before

        self.addCleanup(self.close_console, process)
        return master, process, expect

    @staticmethod
    def close_console(process):
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)

    @unittest.skipUnless(os.environ.get('FORTIS_TEST_EMPTY_CLOUD') == '1',
                         'requires an isolated root container with /var/lib/cloud absent')
    def test_console_digitalocean_profile(self):
        # Run in the isolated offline container. Never modify an existing cloud directory.
        cloud = Path('/var/lib/cloud')
        cloud.mkdir(mode=0o700)
        self.addCleanup(cloud.rmdir)
        marker = cloud / '.autodetect'
        marker.write_text('digitalocean\n')
        self.addCleanup(marker.unlink)
        master, process, expect = self.open_console()
        expect(b'DO PROFILE      Unavailable')
        os.write(master, b'q')
        self.assertEqual(process.wait(timeout=10), 0)
        self.run_action('update', self.release)
        self.assertIn('DO PROFILE      Unavailable', self.run_action('console', 'snapshot').stdout)
        self.assertEqual(list(cloud.iterdir()), [marker])
        self.assertNotIn('DO PROFILE', self.published('node.json'))
        marker.write_text('nocloud\n')
        self.assertNotIn('DO PROFILE', self.run_action('console', 'snapshot').stdout)

    def test_console_keyboard_navigation_and_commands(self):
        (self.path / "firewall-events").write_text("192.0.2.123 GET 200 /v1/networks/:network\n")
        self.run_action('update', self.release)
        master, process, expect = self.open_console()
        try:
            expect(b'[1 Overview]')
            os.write(master, b'\x1bOC')  # Application-cursor Right.
            expect(b'> [on ] Network catalog')
            os.write(master, b'\x1b[B')
            expect(b'> [on ] Price discovery')
            os.write(master, b'\x1b[A ')
            expect(b'> [off] Network catalog')
            os.write(master, b' ')
            expect(b'> [on ] Network catalog')
            # Left from Overview wraps to IPs. The zero shortcut also opens it.
            os.write(master, b'\x1b[D\x1b[D')
            expect(b'[9 IPs]')
            expect(b'Additional')
            os.write(master, b'1')
            expect(b'[1 Overview]')
            os.write(master, b'0')
            expect(b'[9 IPs]')
            if os.geteuid() == 0:
                os.write(master, b'\r')
                expect(b'fortis ip ')
                os.write(master, b'\n')
                expect(b'[9 IPs]')
            os.write(master, b'\x1b[D')
            expect(b'[8 Firewall]')
            if os.geteuid() == 0:
                expect(b'192.0.2.123')
                os.write(master, b'\r')
                expect(b'Requests from 192.0.2.123')
                expect(b'/v1/networks/:network')
                os.write(master, b'b')
            os.write(master, b'\x1b[D')
            expect(b'[7 Actions]')
            os.write(master, b'\x1b[B\x1b[B\r')
            expect(b'Enter a version, commit:SHA or absolute release folder')
            os.write(master, b'commit:' + b'a' * 40 + b'\n')
            expect(b'Type yes to go on')
            os.write(master, b'no\n')
            expect(b'fortis update: cancelled')
            os.write(master, b'n')
            expect(b'Enter an environment name')
            os.write(master, b'COINGECKO_API_KEY\n')
            expect(b'Value (hidden):')
            os.write(master, b'hidden-fixture-value\n')
            output = expect(b'Press Enter to return to the console.')
            self.assertNotIn(b'hidden-fixture-value', output)
            os.write(master, b'\n')
            expect(b'fortis env set COINGECKO_API_KEY: done')
            self.assertEqual(self.run_action('env', 'get', local='COINGECKO_API_KEY').stdout,
                             'hidden-fixture-value\n')
            os.write(master, b'q')
            self.assertEqual(process.wait(timeout=10), 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)

    def test_pages_contain_nothing_private(self):
        self.env_file.write_text('NODE_ENV=development\nPROVIDER_API_KEY=secret-provider-key-123\n')
        self.run_action('update', self.release)
        for name in ('index.html', 'health.html', 'health.json', 'node.json'):
            text = self.published(name)
            for private in ('secret-provider-key-123', str(self.path), str(self.root), 'fortis-native', 'PROVIDER_API_KEY',
                            'runtime.env'):
                self.assertNotIn(private, text, (name, private))

    def test_page_names_a_staged_update_and_how_to_install_it(self):
        self.release_store()
        self.run_action('fetch', 'one')
        self.run_action('update', 'one')
        # What the operator does about releases is in the first page's node section.
        self.assertIn('The installed release is the newest one published', self.published('index.html'))
        publish_release.publish(self.store_folder, self.package('two'), self.key)
        self.run_action('releases')
        self.run_action('tick')
        self.assertIn('<code>fortis fetch two</code>', self.published('index.html'))
        self.run_action('fetch', 'two')
        self.assertIn('<code>fortis update two</code>', self.published('index.html'))
        names = [check['name'] for check in self.health()['orchestrator']['checks']]
        self.assertIn('Releases', names)

    def test_in_a_container_the_runtime_avoids_what_docker_forbids(self):
        self.run_action('update', self.release)
        runs = [json.loads(line) for line in (self.path / 'commands').read_text().splitlines()]
        runs = [command for command in runs if command[0] == 'run']
        self.assertTrue(runs)
        # The gate runs in a container; a direct `make test` may not.
        contained = Path('/.dockerenv').exists() or Path('/run/.containerenv').exists()
        for command in runs:
            for option in ('--no-new-keyring', '--no-pivot'):
                self.assertEqual(option in command, contained, command)

    def test_stopping_the_node_brings_up_the_page_server(self):
        self.direct_https(domain=None)
        self.run_action('update', self.release)
        commands = lambda: [json.loads(line) for line in (self.path / 'commands').read_text().splitlines()]
        before = len([c for c in commands() if c[0] == 'run' and c[-1] == 'fortis-node-page'])
        self.run_action('stop')
        self.assertEqual(len([c for c in commands() if c[0] == 'run' and c[-1] == 'fortis-node-page']), before + 1)
        page = self.launched('page')
        mounts = {mount['destination']: mount for mount in page['config']['mounts']}
        self.assertEqual(mounts['/pages']['source'], str(self.root / 'deployment/public'))
        self.assertIn('ro', mounts['/pages']['options'])
        self.assertEqual(page['config']['process']['args'][-1], '/pages')
        # Starting the node takes the port back.
        self.run_action('start')
        self.assertIn('fortis-node-page SIGTERM', (self.path / 'signals').read_text().split('fortis-node SIGTERM')[-1])
        self.assertTrue(self.node_running())

    # Automatic updates. Every test below drives the supervisor one tick at a
    # time, the way the service does, against a store on loopback.

    def node_report(self):
        return json.loads(self.published('node.json'))

    def plan(self):
        return dict(line.split('=', 1) for line in (self.root / 'update.plan').read_text().splitlines())

    def change_plan(self, **changes):
        """Rewrite fields of the saved plan: how a test lets time pass."""
        values = self.plan()
        values.update({name: str(value) for name, value in changes.items()})
        (self.root / 'update.plan').write_text(''.join(f'{name}={value}\n' for name, value in values.items()))

    def downloads(self, store=None):
        """Paths of the executables asked of the store so far."""
        return [path for path, _ in (store or self.store).requests if 'fortis-node' in path and 'manifest' not in path]

    def test_host_installs_the_newest_release_it_can_run_by_itself(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        self.publish(self.package('two'))
        # Newer still, but made for a host interface this orchestrator does not offer.
        self.publish(self.package('three', host_interface=3))
        self.assertIn('three  (needs host interface 3; this Node OS offers 1 to 2)', self.run_action('releases').stdout)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/two')
        self.assertTrue(self.node_running())
        self.assertEqual(os.readlink(self.root / 'app/previous'), 'releases/one')
        report = self.node_report()
        self.assertEqual(report['schemaVersion'], 1)
        self.assertEqual(report['running']['version'], 'two')
        self.assertEqual(report['running']['sha256'],
                         hashlib.sha256((self.path / 'upload-two/fortis-node').read_bytes()).hexdigest())
        self.assertEqual(report['running']['hostInterface'], 1)
        self.assertLess(abs(report['running']['sinceMs'] - time.time() * 1000), 30000)
        host = report['host']
        self.assertEqual((host['architecture'], host['hostInterfaceMin'], host['hostInterfaceMax'], host['channel'],
                          host['automaticUpdates'], host['store']),
                         (ARCHITECTURE, 1, 2, 'stable', True, self.store.url))
        self.assertIn(host['runsIn'], ('machine', 'container'))
        self.assertTrue(host['nodeOsVersion'])
        update = report['update']
        self.assertEqual((update['state'], update['candidate'], update['installInSeconds']), ('idle', None, None))
        self.assertEqual(update['message'], 'Release two was installed.')
        self.assertLess(abs(update['lastCheckMs'] - time.time() * 1000), 30000)
        self.assertGreater(update['nextCheckMs'], update['lastCheckMs'])
        self.assertEqual(report['skipped'],
                         [{'version': 'three', 'reason': 'needs host interface 3; this Node OS offers 1 to 2'}])
        self.assertEqual([(event['version'], event['result']) for event in report['history']],
                         [('two', 'installed'), ('one', 'installed')])
        # The first page says the same in words, and a release this host cannot
        # run does not make it unhealthy.
        for name in ('index.html',):
            page = self.published(name)
            self.assertIn('Release two was installed.', page)
            self.assertIn('A newer release, three, was not installed: it needs host interface 3', page)
            self.assertIn('A newer Node OS can run it.', page)
        self.assertEqual((self.health()['status'], self.health()['healthy']), (200, True))
        # Nothing is left staged for an operator to install, and the next tick has nothing to do.
        self.assertEqual(self.staged(), [])
        before = len(self.store.requests)
        self.run_action('tick')
        self.assertEqual(len(self.store.requests), before)
        # An operator cannot fetch what the host cannot run either.
        self.assertIn('needs host interface 3', self.run_action('fetch', 'three', success=False).stderr)
        self.assertEqual(self.downloads().count(f'/{ARCHITECTURE}/releases/three/fortis-node'), 0)

    def test_release_needing_another_host_interface_is_refused_however_it_arrives(self):
        result = self.run_action('update', self.package('newer', host_interface=3), success=False)
        self.assertIn('this release needs host interface 3; this Node OS offers 1 to 2', result.stderr)
        for value in ('0', '1001', 'two', ''):
            with self.subTest(host_interface=value):
                self.run_action('update', self.package('bad-' + (value or 'empty'), host_interface=value), success=False)
        self.assertFalse((self.root / 'app/current').exists())
        # Naming interface 1 is the same as naming none.
        self.run_action('update', self.package('explicit', host_interface=1))
        self.assertEqual(self.selected(), 'releases/explicit')
        self.run_action('tick')
        self.assertEqual(self.node_report()['running']['hostInterface'], 1)

    def test_node_os_bounds_gate_selection_download_and_local_install(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        self.run_action('releases')  # Accept a legacy index before migration.
        host_version = self.node_report()['host']['nodeOsVersion']
        version = host_version.removeprefix('v')
        numbered = re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version)
        self.publish(self.package('legacy-compatible'))
        if numbered:
            major, minor, patch = map(int, version.split('.'))
            future = f'{major}.{minor + 10}.{patch}'
            self.publish(self.package('exactly-compatible', min_node_os_version=version,
                                      max_node_os_version=version))
        else:
            future = '1.10.0'
        newest = self.package('needs-newer-os', min_node_os_version=future)
        self.publish(newest)
        if numbered and version != '0.0.0':
            self.publish(self.package('exceeds-maximum', min_node_os_version='0.0.0',
                                      max_node_os_version='0.0.0'))
        self.run_action('tick')
        expected = 'exactly-compatible' if numbered else 'legacy-compatible'
        self.assertEqual(self.selected(), f'releases/{expected}')
        self.assertTrue(self.node_running())
        avoided = 'needs Node OS ' + future if numbered else 'requires a numbered Node OS version'
        skipped = {item['version']: item['reason'] for item in self.node_report()['skipped']}
        self.assertIn(avoided, skipped['needs-newer-os'])
        if numbered and version != '0.0.0':
            self.assertIn('supports Node OS up to 0.0.0', skipped['exceeds-maximum'])
            self.assertTrue(all('exceeds-maximum' not in path for path in self.downloads()))
        self.assertIn(avoided, self.run_action('fetch', 'needs-newer-os', success=False).stderr)
        self.assertIn(avoided, self.run_action('update', newest, success=False).stderr)
        self.assertTrue(all('needs-newer-os' not in path for path in self.downloads()))
        self.assertEqual(self.selected(), f'releases/{expected}')
        self.assertNotIn('needs-newer-os', (self.store_tree / 'index').read_text())
        self.assertTrue((self.root / 'releases.index').is_file())
        self.assertTrue((self.root / 'releases.index-v3').is_file())

        # Losing the upgraded index must never put the updater back on the
        # legacy list, even if both legacy files are still correctly signed.
        (self.store_tree / 'index-v3').unlink()
        refused = self.run_action('releases', success=False)
        self.assertIn('no longer offers the accepted index format', refused.stderr)
        self.assertEqual(self.selected(), f'releases/{expected}')

    def test_bad_versioned_signature_cannot_trigger_a_legacy_index_fallback(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        self.publish(self.package('legacy-compatible'))
        self.publish(self.package('bounded', min_node_os_version='1.2.3'))
        (self.store_tree / 'index-v3.sig').write_bytes(b'invalid signature')
        result = self.run_action('releases', success=False)
        self.assertIn('signature verification failed', result.stderr)
        self.assertEqual(self.selected(), 'releases/one')
        self.assertEqual(self.downloads(), [])
        self.assertFalse(any(path.endswith('/index') for path, _ in self.store.requests))

    def test_minimum_only_and_mismatched_signed_index_bounds(self):
        self.release_store()
        self.run_action('update', self.release)
        version = self.node_report()['host']['nodeOsVersion'].removeprefix('v')
        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
            self.skipTest('requires a numbered Node OS controller build')
        package = self.package('minimum-only', min_node_os_version='0.0.0')
        self.publish(package)
        index = self.store_tree / 'index-v3'
        original = index.read_text()
        index.write_text(original.replace('\t0.0.0\t-\n', f'\t0.0.0\t{version}\n'))
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(self.key),
                        '-out', str(index) + '.sig', str(index)], check=True, capture_output=True)
        refused = self.run_action('fetch', 'minimum-only', success=False)
        self.assertIn('does not match its index entry', refused.stderr)
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.node_running())
        self.run_action('update', package)
        self.assertEqual(self.selected(), 'releases/minimum-only')

    def serve_list(self, text):
        """Put a hand-written, correctly signed list where the store serves it."""
        (self.store_tree / 'index').write_text(text)
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(self.key), '-out', str(self.store_tree / 'index.sig'),
                        str(self.store_tree / 'index')], check=True, capture_output=True)

    def test_release_list_formats_are_parsed_strictly(self):
        self.release_store()
        now, digest = int(time.time() * 1000), 'a' * 64
        later = now + 86400000
        entry = f'release\tone\t{digest}\t256'
        accepted = [
            f'format=1\nsequence=10\npublished_ms={now}\n{entry}\n',
            f'format=2\nsequence=11\npublished_ms={now}\nexpires_ms={later}\nchannel=stable\n{entry}\t1\n',
            f'format=2\nsequence=12\npublished_ms={now}\nexpires_ms={later}\nchannel=stable\n{entry}\t1\n'
            f'release\ttwo\t{digest}\t256\t1000\n',
            f'format=2\nsequence=13\npublished_ms={now}\nexpires_ms={later}\nchannel=stable\n',
        ]
        for sequence, text in enumerate(accepted, 10):
            with self.subTest(accepted=text):
                self.serve_list(text)
                self.assertIn(f'Release index {sequence},', self.run_action('releases').stdout)
        head = f'format=2\nsequence=20\npublished_ms={now}\nexpires_ms={later}\nchannel=stable\n'
        refused = {
            'an unknown format': head.replace('format=2', 'format=4') + entry + '\t1\n',
            'a versioned entry with an absent maximum column': head.replace('format=2', 'format=3') + entry + '\t1\t1.2.3\n',
            'a maximum without a minimum': head.replace('format=2', 'format=3') + entry + '\t1\t-\t1.2.3\n',
            'an inverted version range': head.replace('format=2', 'format=3') + entry + '\t1\t1.10.0\t1.2.3\n',
            'format 2 without its channel': f'format=2\nsequence=20\npublished_ms={now}\nexpires_ms={later}\n{entry}\t1\n',
            'header lines in another order':
                f'format=2\nsequence=20\npublished_ms={now}\nchannel=stable\nexpires_ms={later}\n{entry}\t1\n',
            'a header line twice': head + 'channel=stable\n' + entry + '\t1\n',
            'a channel nobody knows': head.replace('channel=stable', 'channel=nightly') + entry + '\t1\n',
            'no expiry': head.replace(f'expires_ms={later}', 'expires_ms=0') + entry + '\t1\n',
            'an entry without a host interface': head + entry + '\n',
            'host interface zero': head + entry + '\t0\n',
            'host interface above the limit': head + entry + '\t1001\n',
            'host interface that is not a number': head + entry + '\tone\n',
            'a sixth field': head + entry + '\t1\textra\n',
            'a version listed twice': head + entry + '\t1\n' + entry + '\t1\n',
            'a format 1 entry with a host interface': f'format=1\nsequence=20\npublished_ms={now}\n{entry}\t1\n',
            'format 1 with format 2 header lines':
                f'format=1\nsequence=20\npublished_ms={now}\nexpires_ms={later}\nchannel=stable\n{entry}\n',
            'no final line end': head + entry + '\t1',
        }
        for reason, text in refused.items():
            with self.subTest(refused=reason):
                self.serve_list(text)
                self.assertRegex(self.run_action('releases', success=False).stderr,
                                 'release index|invalid bounded integer|invalid (minimum|maximum) Node OS version')
        self.assertEqual(self.staged(), [])

    def test_expired_release_list_is_refused(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        long_ago = int(time.time() * 1000) - 40 * 86400000   # published 40 days ago, valid for 30
        self.publish(self.package('two'), now_ms=long_ago)
        self.assertIn('the release list has expired', self.run_action('releases', success=False).stderr)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        update = self.node_report()['update']
        self.assertEqual((update['state'], update['candidate']), ('failed', None))
        self.assertIn('the release list has expired', update['message'])
        # A store that cannot be used does not make a serving host unhealthy.
        self.assertEqual((self.health()['status'], self.health()['healthy']), (200, True))
        # A list that is still valid is taken again.
        self.publish(self.package('three'), expires_days=1)
        self.change_plan(next_check_ms=0)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/three')

    def test_release_list_for_another_channel_is_refused(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        self.publish(self.package('two'), channel='edge')
        self.assertIn('another channel', self.run_action('releases', success=False).stderr)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertIn('another channel', self.node_report()['update']['message'])
        # A host that follows that channel takes it.
        with self.config.open('a') as file:
            file.write('FORTIS_NATIVE_CHANNEL=edge\n')
        self.change_plan(next_check_ms=0)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/two')
        self.assertEqual(self.node_report()['host']['channel'], 'edge')
        self.config.write_text(self.config.read_text().replace('CHANNEL=edge', 'CHANNEL=nightly'))
        self.assertIn('invalid release channel', self.run_action('status', success=False).stderr)

    def test_install_waits_for_its_random_delay_and_keeps_it_across_restarts(self):
        self.release_store(automatic=True, delay=3600)
        self.run_action('update', self.release)
        self.publish(self.package('two'))
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        report = self.node_report()
        update = report['update']
        self.assertEqual(update['state'], 'waiting')
        self.assertEqual(update['candidate'], {'version': 'two', 'hostInterface': 1, 'bytes': 256})
        self.assertTrue(0 <= update['installInSeconds'] <= 3600, update)
        self.assertIn('Found release two. It will be installed', update['message'])
        self.assertIn('Found release two. It will be installed', self.published('index.html'))
        self.assertIn('http-equiv="refresh"', self.published('index.html'))   # a countdown is worth another look
        self.assertEqual(self.downloads(), [])   # nothing is downloaded before its time
        install_at = int(self.plan()['install_at_ms'])
        self.assertTrue(0 <= install_at - time.time() * 1000 <= 3600 * 1000)
        # The list is asked for again when the wait is over, not before.
        self.assertEqual(update['nextCheckMs'], min(install_at, update['lastCheckMs'] + 600 * 1000))
        # Every tick is a new process: the time chosen is kept, and until it
        # comes nothing is installed. (A wait that happens to end within
        # seconds, once in some hundred runs, cannot show that.)
        if install_at - time.time() * 1000 > 15000:
            requests = len(self.store.requests)
            self.run_action('tick')
            self.assertEqual(self.selected(), 'releases/one')
            self.assertEqual(int(self.plan()['install_at_ms']), install_at)
            self.assertEqual(len(self.store.requests), requests)
            self.assertLessEqual(self.node_report()['update']['installInSeconds'], update['installInSeconds'])
        # The wait is over.
        past = int(time.time() * 1000) - 1000
        self.change_plan(install_at_ms=past, next_check_ms=past)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/two')
        self.assertEqual(self.node_report()['update']['state'], 'idle')
        self.assertNotIn('http-equiv="refresh"', self.published('index.html'))

    def test_random_delay_differs_from_run_to_run(self):
        self.release_store(automatic=True, delay=3600)
        self.run_action('update', self.release)
        self.publish(self.package('two'))
        waits = set()
        for _ in range(4):
            (self.root / 'update.plan').unlink(missing_ok=True)
            self.run_action('tick')
            waits.add(int(self.plan()['install_at_ms']) - int(self.plan()['last_check_ms']))
        self.assertTrue(all(0 <= wait <= 3601 * 1000 for wait in waits), waits)
        self.assertGreater(len(waits), 1)

    def test_automatic_updates_switched_off_install_nothing(self):
        self.release_store(automatic=False)
        self.run_action('update', self.release)
        self.publish(self.package('two'))
        self.store.requests.clear()
        for _ in range(2):
            self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.store.requests, 'disabled installation still checks the signed index')
        self.assertEqual(self.downloads(), [])
        report = self.node_report()
        self.assertEqual((report['update']['state'], report['host']['automaticUpdates']), ('off', False))
        self.assertIn('switched off', report['update']['message'])
        self.assertEqual(int(self.plan()['next_check_ms']) - int(self.plan()['last_check_ms']), 600_000)
        # The operator's commands work as before.
        self.run_action('fetch', 'two')
        self.run_action('update', 'two')
        self.assertEqual(self.selected(), 'releases/two')

    def test_auto_update_cli_persists_override_and_rechecks_when_enabled(self):
        self.assertIn('on', self.run_action('auto-update', 'status').stdout)
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        self.run_action('auto-update', 'off')
        self.assertEqual(self.run_action('auto-update', 'status').stdout.strip(), 'off')
        self.assertEqual((self.root / 'auto-update').stat().st_mode & 0o777, 0o600)
        self.publish(self.package('two', host_interface=2))
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.run_action('auto-update', 'on')
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/two')
        self.assertTrue(self.node_running())

    def test_candidate_waits_for_private_readiness_before_accepting_public_requests(self):
        port = self.free_port()
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_PORT={port}\nFORTIS_NATIVE_HEALTH_ATTEMPTS=10\n')
        package = self.package('gated', host_interface=2)
        hold = self.path / 'hold-candidate-readiness'
        hold.touch()
        args = [str(ROOT / 'image/files/manage-native-node.sh'), str(self.config), 'update', str(package)]
        with subprocess.Popen(args, env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as update:
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    try:
                        fields = dict(item.split('=', 1) for item in self.keeper('state').split()[1:])
                        preview = int(fields.get('preview', '0'))
                        if preview:
                            break
                    except (OSError, ValueError):
                        pass
                    time.sleep(.05)
                else:
                    self.fail('private readiness listener was not created')
                with socket.create_connection(('127.0.0.1', port), timeout=.2) as client:
                    client.sendall(b'GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n')
                    with self.assertRaises(TimeoutError):
                        client.recv(256)
                with socket.create_connection(('127.0.0.1', preview), timeout=1) as client:
                    client.sendall(b'GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n')
                    self.assertIn(b'200', client.recv(256).split(b'\r\n')[0])
            finally:
                hold.unlink(missing_ok=True)
            stdout, stderr = update.communicate(timeout=15)
            self.assertEqual(update.returncode, 0, stdout + stderr)
        self.assertIn('preview=0', self.keeper('state'))
        with socket.create_connection(('127.0.0.1', port), timeout=1) as client:
            client.sendall(b'GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n')
            self.assertIn(b'200', client.recv(256).split(b'\r\n')[0])

    def test_failed_gated_candidate_restores_the_previous_worker(self):
        self.run_action('update', self.release)
        (self.path / 'hold-candidate-readiness').touch()
        failed = self.run_action('update', self.package('gated', host_interface=2), success=False)
        self.assertIn('new release readiness failed', failed.stderr)
        self.assertEqual(self.selected(), 'releases/one')
        self.assertIn('preview=0', self.keeper('state'))
        self.assertTrue(self.node_running())

    def test_invalid_automatic_update_settings_are_refused(self):
        for setting in ('FORTIS_NATIVE_AUTO_UPDATE=2', 'FORTIS_NATIVE_UPDATE_CHECK_SECONDS=29',
                        'FORTIS_NATIVE_UPDATE_CHECK_SECONDS=86401', 'FORTIS_NATIVE_UPDATE_DELAY_SECONDS=3601',
                        'FORTIS_NATIVE_UPDATE_DELAY_SECONDS=soon', 'FORTIS_NATIVE_CHANNEL=Stable'):
            with self.subTest(setting=setting):
                original = self.config.read_text()
                self.config.write_text(original + setting + '\n')
                self.run_action('status', success=False)
                self.config.write_text(original)
        with self.config.open('a') as file:
            file.write('FORTIS_NATIVE_UPDATE_CHECK_SECONDS=30\nFORTIS_NATIVE_UPDATE_DELAY_SECONDS=3600\n'
                       'FORTIS_NATIVE_CHANNEL=edge\nFORTIS_NATIVE_AUTO_UPDATE=1\n')
        self.run_action('status')

    def test_release_store_spellings(self):
        def configured(store):
            original = self.config.read_text()
            self.config.write_text(original + f'FORTIS_NATIVE_RELEASE_STORE={store}\nFORTIS_NATIVE_AUTO_UPDATE=0\n')
            try:
                return subprocess.run([str(ROOT / 'image/files/manage-native-node.sh'), str(self.config), 'tick'],
                                      env=self.environment, capture_output=True, text=True, timeout=20)
            finally:
                self.config.write_text(original)

        self.assertEqual(configured('github:FortisNet/node-os').returncode, 0)
        self.assertEqual(self.node_report()['host']['store'], 'github:FortisNet/node')
        for store in ('github:FortisNet/node', 'github:a/b.c_d-e', 'flat:https://example.org/downloads',
                      'https://example.org/store'):
            with self.subTest(accepted=store):
                self.assertEqual(configured(store).returncode, 0)
                # Shown as it was written.
                self.assertEqual(self.node_report()['host']['store'], store)
        for store in ('github:FortisNet', 'github:/node-os', 'github:FortisNet/', 'github:-a/b', 'github:a-/b',
                      'github:a--b/c', 'github:a/b/c', 'github:a/..', 'github:a b/c', 'github:a/b?x', 'github:' + 'a' * 40 + '/b',
                      'flat:http://example.org/x', 'flat:example.org', 'http://example.org', 'https://example.org/',
                      'https://user:secret@example.org/store', 'https://example.org/store?token=secret', 'gitlab:a/b'):
            with self.subTest(refused=store):
                result = configured(store)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('invalid release store settings', result.stderr)

    def test_release_that_failed_to_install_is_not_tried_again(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        self.publish(self.package('two'))
        (self.path / 'fail-target').write_text('releases/two')
        self.run_action('tick')
        # Undone by the update itself: the release before runs again.
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.node_running())
        report = self.node_report()
        self.assertEqual((report['update']['state'], report['update']['candidate']), ('failed', None))
        self.assertIn('Installing release two did not work and was undone', report['update']['message'])
        self.assertEqual(report['skipped'], [{'version': 'two', 'reason':
                                              'did not install on this host and is not tried again automatically'}])
        self.assertEqual(report['history'][0]['version'], 'two')
        self.assertEqual(report['history'][0]['result'], 'rolled-back')
        self.assertEqual(len(self.downloads()), 1)
        # Whatever made it fail is gone, and the time for the next check has come.
        (self.path / 'fail-target').unlink()
        for _ in range(2):
            self.change_plan(next_check_ms=0)
            self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertEqual(len(self.downloads()), 1)
        self.assertEqual(self.node_report()['update']['state'], 'idle')
        self.assertIn('A newer release, two, was not installed: it did not install on this host',
                      self.published('index.html'))
        # A release published after it is installed as usual.
        self.publish(self.package('three'))
        self.change_plan(next_check_ms=0)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/three')

    def test_release_an_operator_saw_fail_is_not_installed_automatically(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        two = self.package('two')
        (self.path / 'fail-target').write_text('releases/two')
        self.run_action('update', two, success=False)   # by hand: undone and set aside
        (self.path / 'fail-target').unlink()
        self.publish(two)
        for _ in range(2):
            self.change_plan(next_check_ms=0) if (self.root / 'update.plan').exists() else None
            self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.node_running())
        self.assertEqual(len(self.downloads()), 1)
        self.assertEqual(self.node_report()['skipped'][0]['version'], 'two')

    def test_install_that_a_dying_process_left_unfinished_is_not_tried_again(self):
        self.release_store(automatic=True, delay=3600)
        self.run_action('update', self.release)
        self.publish(self.package('two'))
        self.run_action('tick')
        self.assertEqual(self.node_report()['update']['state'], 'waiting')
        # As a supervisor that lost power in the middle of installing would leave it.
        self.change_plan(state='installing')
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        update = self.node_report()['update']
        self.assertEqual((update['state'], update['candidate']), ('failed', None))
        self.assertIn('was interrupted', update['message'])
        self.change_plan(next_check_ms=0)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertEqual(self.downloads(), [])

    def test_unreachable_store_is_asked_again_and_changes_nothing(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        state = self.keeper('state')
        self.store.close()
        before_check = time.time() * 1000
        self.run_action('tick')
        after_check = time.time() * 1000
        self.assertEqual(self.keeper('state'), state)
        self.assertEqual(self.selected(), 'releases/one')
        report = self.node_report()
        self.assertEqual(report['update']['state'], 'failed')
        self.assertIn('The release store could not be checked', report['update']['message'])
        self.assertIsNone(report['update']['lastCheckMs'])
        # Asked again one interval later, not at every tick.
        self.assertAlmostEqual(report['update']['nextCheckMs'] - (before_check + after_check) / 2,
                               600_000, delta=(after_check - before_check) / 2 + 1)
        # Not a fault of this host: it serves, and says so.
        health = self.health()
        self.assertEqual((health['status'], health['healthy']), (200, True))
        releases = next(check for check in health['orchestrator']['checks'] if check['name'] == 'Releases')
        self.assertEqual(releases['state'], 'healthy')
        self.assertIn('has not answered yet', releases['detail'])

    def test_stopped_node_is_not_started_by_an_automatic_install(self):
        self.release_store(automatic=True)
        self.run_action('update', self.release)
        self.publish(self.package('two'))
        self.run_action('stop')
        self.assertFalse(self.node_running())
        self.store.requests.clear()
        # The supervisor starts a stopped node at its next tick, as it always
        # did, with the release it had: the updater does not run in that tick.
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertEqual(self.store.requests, [])
        self.assertFalse((self.root / 'update.plan').exists())
        # A candidate that is already due is not installed into a stopped node either.
        self.run_action('stop')
        past = int(time.time() * 1000) - 1000
        (self.root / 'update.plan').write_text(
            f'state=waiting\nmessage=Found release two.\nlast_check_ms={past}\nnext_check_ms={past}\ncandidate=two\n'
            f'candidate_manifest={hashlib.sha256((self.path / "upload-two/manifest").read_bytes()).hexdigest()}\n'
            f'candidate_bytes=256\ncandidate_interface=1\ninstall_at_ms={past}\n')
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertEqual(self.downloads(), [])
        # While it runs, the update goes ahead.
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/two')

    def test_flat_store_uses_exact_version_as_release_tag(self):
        self.release_store(automatic=True, layout='flat')
        self.assertEqual(sorted(path.name for path in self.store_folder.iterdir()), ['node-channel-stable', 'one'])
        self.run_action('update', self.release)
        self.publish(self.package('node-9ed7c09016ee'))
        self.assertTrue((self.store_folder / f'node-9ed7c09016ee/fortis-node-{ARCHITECTURE}.manifest.sig').is_file())
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/node-9ed7c09016ee')
        asked = [path for path, _ in self.store.requests]
        for path in (f'/node-channel-stable/index-{ARCHITECTURE}', f'/node-channel-stable/index-{ARCHITECTURE}.sig',
                     f'/node-9ed7c09016ee/fortis-node-{ARCHITECTURE}', f'/node-9ed7c09016ee/fortis-node-{ARCHITECTURE}.manifest',
                     f'/node-9ed7c09016ee/fortis-node-{ARCHITECTURE}.manifest.sig'):
            self.assertIn(path, asked)
        self.assertEqual(self.node_report()['host']['store'], 'flat:' + self.store.url)
        # The operator's commands read the same layout; a list for another
        # channel lives in another folder and is simply not this host's.
        self.publish(self.package('1.2.3'))
        self.publish(self.package('edge-only'), channel='edge')
        listing = self.run_action('releases').stdout
        self.assertIn('1.2.3', listing)
        self.assertNotIn('edge-only', listing)
        self.run_action('fetch', '1.2.3')
        self.assertIn((f'/1.2.3/fortis-node-{ARCHITECTURE}', 'bytes=0-255'), self.store.requests)
        self.run_action('update', '1.2.3')
        self.assertEqual(self.selected(), 'releases/1.2.3')

    def second_store(self):
        """The same files on another port: where a redirect to another host leads."""
        other = Store(self.store_folder, self.store_certificate, self.store_key)
        self.addCleanup(other.close)
        return other

    def test_redirects_are_followed_for_the_list_and_for_ranged_downloads(self):
        self.release_store()
        large = self.package('large', padding=5 * 1024 * 1024 + 123)
        self.publish(large)
        other = self.second_store()
        tree = f'/{ARCHITECTURE}'
        # A whole address on another host, a path on the same host, and one
        # relative to the folder of the file that answered.
        self.store.redirects[f'{tree}/index'] = (302, f'{other.url}{tree}/index')
        self.store.redirects[f'{tree}/index.sig'] = (301, '/elsewhere/signature')
        self.store.redirects['/elsewhere/signature'] = (307, f'../{ARCHITECTURE}/releases/../index.sig')
        self.store.redirects[f'{tree}/releases/large/manifest'] = (303, 'manifest.sig/../manifest')
        self.store.redirects[f'{tree}/releases/large/fortis-node'] = (308, f'{other.url}{tree}/releases/large/fortis-node')
        self.assertIn('Release index 2, 2 release(s)', self.run_action('releases').stdout)
        self.assertIn((f'{tree}/index', None), other.requests)
        self.run_action('fetch', 'large')
        self.assertEqual((self.root / 'staged/large/fortis-node').read_bytes(), (large / 'fortis-node').read_bytes())
        ranges = ['bytes=0-2097151', 'bytes=2097152-4194303', 'bytes=4194304-5243258']
        # Every range is asked of the store, which redirects it, and then of where it leads.
        for store in (self.store, other):
            self.assertEqual([header for path, header in store.requests if path == f'{tree}/releases/large/fortis-node'],
                             ranges)

    def test_redirects_to_http_or_without_end_are_refused(self):
        self.release_store()
        index = f'/{ARCHITECTURE}/index'
        self.store.redirects[index] = (302, f'http://127.0.0.1:{self.free_port()}{index}')
        self.assertIn('redirects to an address that is not https', self.run_action('releases', success=False).stderr)
        self.store.redirects[index] = (302, f'ftp://127.0.0.1{index}')
        self.assertIn('not https', self.run_action('releases', success=False).stderr)
        self.store.redirects[index] = (302, '')
        self.run_action('releases', success=False)
        # Five redirects for one file are followed; a sixth is not.
        self.store.redirects[index] = (302, '/hop/1')
        for hop in range(1, 5):
            self.store.redirects[f'/hop/{hop}'] = (302, f'/hop/{hop + 1}')
        (self.store_folder / 'hop').mkdir()
        shutil.copyfile(self.store_tree / 'index', self.store_folder / 'hop/5')
        self.assertIn('Release index 1', self.run_action('releases').stdout)
        self.store.redirects['/hop/5'] = (302, index + '?again')
        self.assertIn('redirects too many times', self.run_action('releases', success=False).stderr)
        # A status that is not a redirect to follow is not followed.
        self.store.redirects[index] = (300, '/hop/5')
        self.assertIn('does not have a requested file', self.run_action('releases', success=False).stderr)
        self.assertEqual(self.staged(), [])

    def test_format_one_release_list_still_works(self):
        self.release_store(automatic=True, index_format=1)
        self.run_action('update', self.release)
        self.publish(self.package('two'), index_format=1)
        self.assertTrue((self.store_tree / 'index').read_text().startswith('format=1\nsequence=2\npublished_ms='))
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/two')
        self.assertEqual(self.node_report()['skipped'], [])
        # The publishing tool carries a format 1 list over into format 2.
        self.publish(self.package('three'))
        lines = (self.store_tree / 'index').read_text().splitlines()
        self.assertEqual((lines[0], lines[1], lines[4]), ('format=2', 'sequence=3', 'channel=stable'))
        self.assertTrue(all(line.endswith('\t1') for line in lines[5:]))
        self.change_plan(next_check_ms=0)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/three')

    def new_host_with_store(self, *releases, reachable=True, **settings):
        """A new host whose image names a release store holding `releases`."""
        host = self.new_host(FORTIS_NATIVE_RELEASE_STORE=None, **settings)
        self.store_folder, self.store_layout = self.path / 'store', 'tree'
        self.store_folder.mkdir()
        for release in releases:
            self.publish(release)
        self.store = Store(self.store_folder, self.server_certificate, self.server_key)
        self.addCleanup(self.store.close)
        if not reachable:
            self.store.close()
        with (host / 'etc/fortis/first-boot.conf').open('a') as file:
            file.write(f'FORTIS_NATIVE_RELEASE_STORE={self.store.url}\nFORTIS_NATIVE_RELEASE_STORE_LOOPBACK=1\n')
        self.first_boot(host)
        return host

    def test_first_start_installs_the_newest_release_from_the_store(self):
        # The wait before an install is for running hosts; a first start does not wait.
        self.new_host_with_store(self.release, self.package('two'), FORTIS_NATIVE_UPDATE_DELAY_SECONDS='3600')
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/two')
        self.assertTrue(self.node_running())
        # The release in the image was never installed.
        self.assertEqual(sorted(path.name for path in (self.root / 'app/releases').iterdir()), ['two'])
        report = self.node_report()
        self.assertEqual((report['running']['version'], report['update']['state']), ('two', 'idle'))
        self.assertEqual(self.health()['status'], 200)
        self.assertNotIn('Setup', [check['name'] for check in self.health()['orchestrator']['checks']])

    def test_first_start_installs_the_release_in_the_image_when_the_store_is_silent(self):
        self.new_host_with_store(self.release, self.package('two'), reachable=False)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.node_running())
        report = self.node_report()
        self.assertEqual((report['running']['version'], report['update']['state']), ('one', 'failed'))
        self.assertIn('The release store could not be checked', report['update']['message'])
        self.assertEqual(self.health()['status'], 200)

    def test_first_start_shows_a_message_when_no_channel_index_exists(self):
        self.new_host_with_store()
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.node_running())
        report = self.node_report()
        message = 'No signed node release is available on this channel yet.'
        self.assertEqual(report['update']['message'], message)
        self.assertIn(message, self.published('index.html'))

    def test_first_start_fetches_a_signed_release_without_a_baked_node(self):
        host = self.new_host_with_store(self.package('two'), FORTIS_NATIVE_BAKED_RELEASE='')
        self.assertTrue((host / 'usr/share/fortis/node-release').is_dir())
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/two')
        self.assertTrue(self.node_running())
        self.assertNotIn('Setup', [check['name'] for check in self.health()['orchestrator']['checks']])

    def test_first_start_downloads_nothing_when_the_image_has_the_newest_release(self):
        self.new_host_with_store(self.release)
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertEqual(self.downloads(), [])
        self.assertEqual(self.node_report()['update']['state'], 'idle')

    def test_first_start_falls_back_to_the_image_when_the_store_release_does_not_hold(self):
        self.new_host_with_store(self.release, self.package('two'))
        (self.path / 'fail-target').write_text('releases/two')
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.node_running())
        self.assertEqual(self.node_report()['skipped'][0]['version'], 'two')

    def new_host(self, **settings):
        """An image's contents under a scratch folder, and the host configured from them."""
        self.path.chmod(0o755)
        host = self.path / 'host'
        share = host / 'usr/share/fortis'
        share.mkdir(parents=True)
        shutil.copyfile(self.public, share / 'release-public.pem')
        shutil.copytree(self.release, share / 'node-release')
        tls = self.path / 'tls'
        tls.mkdir()
        ca, certificate, key, _ = create_certificates(tls, 'IP:127.0.0.1')
        self.server_certificate, self.server_key = certificate, key
        ports = self.free_ports(3)
        self.authority = Authority(self.path / 'authority', ca, tls / 'ca.key', certificate, key, ports[1])
        self.addCleanup(self.authority.close)
        values = {'FORTIS_HTTPS_IP': '127.0.0.1', 'FORTIS_NATIVE_TLS_CA': str(ca),
                  'FORTIS_NATIVE_ACME_DIRECTORY': self.authority.url('/dir'), 'FORTIS_NATIVE_ACME_LOOPBACK': '1',
                  'FORTIS_NATIVE_PORT': ports[0], 'FORTIS_NATIVE_HTTP_PORT': ports[1],
                  'FORTIS_NATIVE_HEALTH_HOST_PORT': ports[2],
                  'FORTIS_NATIVE_RUNTIME_STATE': str(self.path / 'runtime-state'),
                  'FORTIS_NATIVE_REQUIRE_CLOCK': '0', 'FORTIS_NATIVE_PREFLIGHT': '0', 'FORTIS_NATIVE_VERIFY_PID': '0',
                  'FORTIS_NATIVE_RELEASE_STORE': '',
                  'FORTIS_NATIVE_HEALTH_ATTEMPTS': '1', 'FORTIS_NATIVE_OBSERVE_SECONDS': '0'}
        values.update(settings)
        (host / 'etc/fortis').mkdir(parents=True)
        (host / 'etc/fortis/first-boot.conf').write_text(
            ''.join(f'{key}={value}\n' for key, value in values.items() if value is not None))
        self.config = host / 'etc/fortis/orchestrator.conf'
        self.root = host / 'var/lib/fortis/state'
        self.database = host / 'var/lib/fortis/data/kv'
        self.certificates = host / 'var/lib/fortis/certificates'
        return host

    def first_boot(self, host):
        result = subprocess.run([str(ROOT / 'image/files/manage-native-node.sh'), str(self.config), 'first-boot',
                                 str(host)], env=self.environment, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_gateway_ticket_is_host_only(self):
        import base64
        keys = [base64.b64encode(bytes.fromhex('0000000b') + b'ssh-ed25519' +
                                 bytes.fromhex('00000020') + bytes([i]) * 32).decode() for i in range(4)]
        secret = 'ab' * 32
        ticket = ','.join([secret, str(int(time.time()) + 1200), *keys])
        host = self.new_host(FORTIS_VPN_TICKET=ticket)
        (host / 'etc/ssh').mkdir()
        guard = host / 'usr/libexec/fortis/gateway-guard'
        guard.parent.mkdir(parents=True)
        guard.touch()
        self.assertNotIn(secret, self.first_boot(host))
        etc = host / 'etc/fortis'
        self.assertFalse((etc / 'first-boot.conf').exists())
        for file in [self.config, etc / 'node.env', host / 'etc/ssh/fortis-alpine']:
            self.assertNotIn(secret, file.read_text())
        self.assertEqual((etc / 'gateway-ticket').stat().st_mode & 0o777, 0o600)
        lines = (host / 'etc/ssh/fortis-alpine').read_text().splitlines()
        self.assertEqual(len(lines), 4)
        for key, line in zip(keys, lines):
            self.assertTrue(line.startswith('restrict,command='))
            self.assertTrue(line.endswith(' ssh-ed25519 ' + key))
        self.assertIn('fortis-receipt 127.0.0.1 eth0 32', lines[2])
        self.assertFalse((etc / 'fortiswire.enabled').exists())
        self.first_boot(host)
        self.assertEqual((host / 'etc/ssh/fortis-alpine').read_text().splitlines(), lines)

    def test_gateway_bad_ticket_never_installs_access(self):
        host = self.new_host(FORTIS_VPN_TICKET='invalid')
        guard = host / 'usr/libexec/fortis/gateway-guard'
        guard.parent.mkdir(parents=True)
        guard.touch()
        result = subprocess.run([str(ROOT / 'image/files/manage-native-node.sh'), str(self.config),
                                 'first-boot', str(host)], env=self.environment, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((host / 'etc/ssh/fortis-alpine').exists())
        self.assertFalse(self.config.exists())

    def test_new_host_configures_itself_and_installs_the_baked_release(self):
        host = self.new_host(FORTIS_NATIVE_RELEASE_STORE='')
        self.assertIn('Host configured', self.first_boot(host))
        settings = dict(line.split('=', 1) for line in self.config.read_text().splitlines())
        self.assertEqual(settings['FORTIS_NATIVE_ROOT'], str(self.root))
        self.assertEqual(settings['FORTIS_NATIVE_BAKED_RELEASE'], str(host / 'usr/share/fortis/node-release'))
        self.assertEqual((settings['FORTIS_NATIVE_HTTPS'], settings['FORTIS_NATIVE_REQUIRE_MOUNT']), ('1', '0'))
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        node = dict(line.split('=', 1) for line in (host / 'etc/fortis/node.env').read_text().splitlines())
        self.assertEqual(node['FORTIS_HTTPS_IP'], '127.0.0.1')
        self.assertEqual((host / 'etc/fortis/node.env').stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.database.stat().st_mode & 0o777, 0o700)
        # Nothing is installed by first boot itself; the supervisor does that.
        self.assertFalse((self.root / 'app/current').exists())
        self.assertEqual(self.authority.requests, 0)

        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.node_running())

        self.assertTrue((self.certificates / 'current/ip.pem').exists())
        report = self.health()
        self.assertEqual((report['status'], report['node']['state'], report['node']['version']), (200, 'serving', 'one'))
        self.assertNotIn('Setup', [check['name'] for check in report['orchestrator']['checks']])
        self.assertIn('The node is running', self.published('index.html'))

        # Running first boot again changes nothing.
        before = self.config.read_text()
        self.assertIn('Host already configured', self.first_boot(host))
        self.assertEqual(self.config.read_text(), before)
        self.run_action('tick')
        self.assertTrue(self.node_running())

    def test_first_boot_defaults_to_fortisnet_stable_updates(self):
        host = self.new_host(FORTIS_NATIVE_RELEASE_STORE=None)
        self.first_boot(host)
        settings = dict(line.split('=', 1) for line in self.config.read_text().splitlines())
        self.assertEqual(settings['FORTIS_NATIVE_RELEASE_STORE'], 'github:FortisNet/node')
        self.assertEqual(settings['FORTIS_NATIVE_CHANNEL'], 'stable')
        self.assertEqual(settings['FORTIS_NATIVE_AUTO_UPDATE'], '1')
        self.assertFalse((self.root / 'app/current').exists())

    def test_first_boot_location_persists_and_is_published(self):
        host = self.new_host(FORTIS_NATIVE_LOCATION_COUNTRY='GB', FORTIS_NATIVE_LOCATION_REGION='london')
        self.first_boot(host)
        self.run_action('tick')
        expected = {'provider': None, 'region': 'london', 'zone': None, 'countryCode': 'GB', 'source': 'operator'}
        self.assertEqual(self.health()['orchestrator']['location'], expected)
        self.assertEqual(json.loads(self.published('node.json'))['host']['location'], expected)
        self.assertIn('>127.0.0.1</a> GB</dd>', self.published('index.html'))
        self.run_action('update', self.package('two'))
        self.assertEqual(self.health()['orchestrator']['location'], expected)

    def test_new_host_waits_for_a_certificate_without_blaming_the_release(self):
        host = self.new_host()
        self.first_boot(host)
        self.authority.refuse_orders = True
        self.run_action('tick')
        self.assertFalse((self.root / 'app/current').exists())
        report = self.health()
        setup = next(check for check in report['orchestrator']['checks'] if check['name'] == 'Setup')
        self.assertEqual(setup['state'], 'waiting')
        self.assertIn('did not issue a certificate', setup['detail'])
        self.assertIn('did not issue a certificate', self.published('index.html'))
        self.assertIn('This host is being set up', self.published('index.html'))
        # The release was never tried, so it is not quarantined.
        quarantine = self.root / 'quarantine'
        self.assertEqual(list(quarantine.iterdir()) if quarantine.exists() else [], [])
        # It does not ask again straight away...
        orders = self.authority.requests
        self.run_action('tick')
        self.assertEqual(self.authority.requests, orders)
        self.assertIn('Waiting to ask for a certificate again', self.published('index.html'))
        # ...and installs by itself once the authority answers.
        self.authority.refuse_orders = False
        (self.root / 'certificates.next').unlink()
        self.run_action('tick')
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue(self.node_running())
        self.assertNotIn('did not issue', self.published('index.html'))

    def test_new_host_without_a_public_address_says_so_and_asks_nobody(self):
        host = self.new_host(FORTIS_HTTPS_IP='10.1.2.3', FORTIS_NATIVE_ACME_LOOPBACK=None,
                             FORTIS_NATIVE_ADDRESS_LOOKUP='off')
        self.first_boot(host)
        self.run_action('tick')
        self.assertFalse((self.root / 'app/current').exists())
        self.assertIn('not a public one', self.published('index.html'))
        self.assertEqual(self.authority.requests, 0)

    def lookup_services(self, host, *answers):
        """Stand-in address services, one per answer, named in the host's first-boot settings."""
        folder = self.path / 'lookup'
        folder.mkdir()
        for index, answer in enumerate(answers):
            (folder / str(index)).write_text(answer)
        services = Store(folder, self.server_certificate, self.server_key)
        self.addCleanup(services.close)
        with (host / 'etc/fortis/first-boot.conf').open('a') as file:
            file.write('FORTIS_NATIVE_ADDRESS_LOOKUP=' +
                       ' '.join(f'{services.url}/{index}' for index in range(len(answers))) +
                       '\nFORTIS_NATIVE_RELEASE_STORE_LOOPBACK=1\n')
        return services

    def node_environment(self, host):
        return dict(line.split('=', 1) for line in (host / 'etc/fortis/node.env').read_text().splitlines())

    def test_host_behind_address_translation_finds_its_public_address(self):
        host = self.new_host(FORTIS_HTTPS_IP='10.1.2.3', FORTIS_NATIVE_ACME_LOOPBACK=None)
        services = self.lookup_services(host, '8.8.4.4\n', '8.8.4.4')
        self.first_boot(host)
        self.assertEqual(self.node_environment(host)['FORTIS_HTTPS_IP'], '10.1.2.3')
        self.run_action('tick')
        environment = self.node_environment(host)
        self.assertEqual(environment['FORTIS_HTTPS_IP'], '8.8.4.4')
        self.assertEqual(environment['FORTIS_HEALTH_PORT'], '8081')   # the rest is kept
        self.assertEqual((host / 'etc/fortis/node.env').stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(services.requests), 2)
        self.assertIn('Found this host', self.published('index.html'))
        # Nothing was installed and nobody was asked for a certificate in that tick.
        self.assertFalse((self.root / 'app/current').exists())
        self.assertEqual(self.authority.requests, 0)

    def address_not_believed(self, *answers):
        host = self.new_host(FORTIS_HTTPS_IP='10.1.2.3', FORTIS_NATIVE_ACME_LOOPBACK=None)
        services = self.lookup_services(host, *answers)
        self.first_boot(host)
        self.run_action('tick')
        self.assertEqual(self.node_environment(host)['FORTIS_HTTPS_IP'], '10.1.2.3')
        self.assertIn('could not be found', self.published('index.html'))
        # It does not ask again straight away.
        asked = len(services.requests)
        self.assertGreater(asked, 0)
        self.run_action('tick')
        self.assertEqual(len(services.requests), asked)
        self.assertEqual(self.authority.requests, 0)

    def test_address_services_that_disagree_are_not_believed(self):
        self.address_not_believed('8.8.4.4', '8.8.8.8')

    def test_address_service_naming_a_private_address_is_not_believed(self):
        self.address_not_believed('192.168.1.5')

    def test_address_service_answering_with_a_page_is_not_believed(self):
        self.address_not_believed('<html>8.8.4.4</html>')

    def test_first_boot_needs_the_release_key_from_the_image(self):
        host = self.new_host()
        (host / 'usr/share/fortis/release-public.pem').unlink()
        result = subprocess.run([str(ROOT / 'image/files/manage-native-node.sh'), str(self.config), 'first-boot',
                                 str(host)], env=self.environment, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no release key', result.stderr)
        self.assertFalse(self.config.exists())

    def test_baked_release_that_fails_to_verify_is_not_installed(self):
        host = self.new_host()
        self.first_boot(host)
        with (host / 'usr/share/fortis/node-release/fortis-node').open('ab') as file:
            file.write(b'tampered')
        self.run_action('tick')
        self.assertFalse((self.root / 'app/current').exists())
        self.assertIn('cannot be used', self.published('index.html'))
        self.assertEqual(self.authority.requests, 0)

    def test_modified_installed_release_refused(self):
        self.run_action('update', self.release)
        binary = self.root / 'app/releases/one/fortis-node'
        binary.chmod(0o755)
        binary.write_bytes(b'changed')
        self.run_action('start', success=False)

    def test_forced_shutdown_refused(self):
        self.run_action('update', self.release)
        (self.path / 'force-kill').touch()
        self.run_action('update', self.package('two'), success=False)
        self.assertEqual(self.selected(), 'releases/one')

    def test_update_lock_refuses_concurrent_process(self):
        import fcntl
        self.root.mkdir()
        with (self.root / 'update.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.run_action('update', self.release, success=False)

    def test_symlinked_payload_refused(self):
        binary = self.release / 'fortis-node'
        other = self.path / 'external'
        binary.rename(other)
        binary.symlink_to(other)
        self.run_action('update', self.release, success=False)

    def test_bad_config_permissions_refused(self):
        self.config.chmod(0o644)
        self.run_action('update', self.release, success=False)

    def test_insufficient_backup_space_restores_previous_code(self):
        self.run_action('update', self.release)
        # A file with a huge declared length and no stored data: a full copy
        # would have to write all of it, so it cannot fit.
        with (self.database / 'sparse').open('wb') as file:
            file.truncate(8 * 1024 ** 4)
        self.run_action('update', self.package('two'), success=False)
        self.assertEqual(self.selected(), 'releases/one')
        self.assertEqual(len(list((self.root / 'backups').iterdir())), 1)

    def test_failed_backup_removes_partial_copy_and_restores_code(self):
        self.run_action('update', self.release)
        (self.database / 'kept').write_bytes(b'data')
        os.mkfifo(self.database / 'zz-not-a-file')
        result = self.run_action('update', self.package('two'), success=False)
        self.assertIn('partial copy removed', result.stderr)
        self.assertEqual(self.selected(), 'releases/one')
        self.assertEqual(len(list((self.root / 'backups').iterdir())), 1)

    def test_backup_keeps_contents_owner_mode_and_time(self):
        self.run_action('update', self.release)
        (self.database / 'nested').mkdir(mode=0o750)
        file = self.database / 'nested/fortis.kv'
        file.write_bytes(os.urandom(300000))
        file.chmod(0o640)
        os.utime(file, (1700000000, 1700000000))
        (self.database / 'link').symlink_to('nested/fortis.kv')
        self.run_action('update', self.package('two'))
        backup = max((self.root / 'backups').iterdir(), key=lambda path: path.stat().st_mtime_ns)
        copy = backup / 'nested/fortis.kv'
        self.assertEqual(copy.read_bytes(), file.read_bytes())
        self.assertEqual(copy.stat().st_mode & 0o7777, 0o640)
        self.assertEqual(int(copy.stat().st_mtime), 1700000000)
        self.assertEqual((backup / 'nested').stat().st_mode & 0o7777, 0o750)
        self.assertEqual(os.readlink(backup / 'link'), 'nested/fortis.kv')

    def test_active_database_writer_refused(self):
        import fcntl
        self.run_action('update', self.release)
        with (self.database / 'fortis.kv.lock').open('r+') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.run_action('update', self.package('two'), success=False)
        self.assertEqual(self.selected(), 'releases/one')

    def test_invalid_recovery_target_never_selected(self):
        self.run_action('update', self.release)
        (self.root / 'pending').write_text('../../escape\n')
        self.run_action('recover', success=False)
        self.assertEqual(self.selected(), 'releases/one')
        self.assertTrue((self.root / 'pending').exists())

    def test_host_service_bounds_repeated_crashes(self):
        self.run_action('update', self.release)
        (self.path / 'crash-loop').touch()
        # The running node dies, and every restart dies again shortly after.
        os.kill(json.loads((self.path / 'state.json').read_text())['pids']['fortis-node'], 9)
        result = subprocess.run([str(ROOT / 'image/files/run-native-service.sh'), str(self.config)],
                                env=self.environment, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Repeated native node crashes', result.stderr)

    def test_missing_mount_refused(self):
        self.config.write_text(self.config.read_text().replace('FORTIS_NATIVE_REQUIRE_MOUNT=0', 'FORTIS_NATIVE_REQUIRE_MOUNT=1'))
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_runtime_environment_permissions_refused(self):
        self.env_file.chmod(0o644)
        self.run_action('update', self.release, success=False)

    def test_duplicate_manifest_fields_refused(self):
        with (self.release / 'manifest').open('a') as file:
            file.write('storage_epoch=1\n')
        self.sign(self.release)
        self.run_action('update', self.release, success=False)

    def test_oversized_signature_refused(self):
        (self.release / 'manifest.sig').write_bytes(b'x' * 16385)
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_previous_persistence_does_not_hide_current_write_failure(self):
        (self.path / 'write-fails').touch()
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_signature_by_another_key_or_key_type_refused(self):
        other = self.path / 'other.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-out', str(other)], check=True, capture_output=True)
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(other), '-out',
                        str(self.release / 'manifest.sig'), str(self.release / 'manifest')],
                       check=True, capture_output=True)
        self.run_action('update', self.release, success=False)
        self.sign(self.release)
        signature = bytearray((self.release / 'manifest.sig').read_bytes())
        signature[-1] ^= 1
        (self.release / 'manifest.sig').write_bytes(signature)
        self.run_action('update', self.release, success=False)
        self.sign(self.release)
        self.public.write_text('-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----\n')
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_configured_ca_bundle_is_not_overridden(self):
        self.env_file.write_text('NODE_ENV=development\nFORTIS_CA_BUNDLE_PATH=/data/ca-bundle.pem\n')
        self.run_action('update', self.release)
        environment = self.launched()['config']['process']['env']
        self.assertEqual([value for value in environment if value.startswith('FORTIS_CA_BUNDLE_PATH=')],
                         ['FORTIS_CA_BUNDLE_PATH=/data/ca-bundle.pem'])

    def test_dedicated_health_port_is_inherited(self):
        health, port = self.free_ports(2)
        with self.env_file.open('a') as file:
            file.write('FORTIS_HEALTH_PORT=8081\n')
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_HEALTH_HOST_PORT={health}\nFORTIS_NATIVE_PORT={port}\n')
        self.run_action('update', self.release)
        launched = self.launched()
        self.assertEqual(launched['listeners'], [f'127.0.0.1:{port}', f'127.0.0.1:{health}'])
        self.assertIn('FORTIS_LISTEN_FDS=8080=3,8081=4', launched['config']['process']['env'])

    def direct_https(self, domain='node.example'):
        # The certificate process is a different, unprivileged user when the
        # tests run as an administrator: it must be able to reach its own
        # state, the challenge directory and the trust file, and nothing else.
        self.path.chmod(0o755)
        self.certificates = self.path / 'certificates'
        self.challenges = self.path / 'challenges'
        self.certificates.mkdir()
        self.challenges.mkdir()
        with self.env_file.open('a') as file:
            file.write('FORTIS_HEALTH_PORT=8081\nFORTIS_HTTPS_CERT_DIR=/certificates\n'
                       'FORTIS_ACME_CHALLENGE_DIR=/acme\nFORTIS_HTTP_REDIRECT_PORT=8082\n'
                       'FORTIS_HTTPS_IP=127.0.0.1\n' + (f'FORTIS_HTTPS_DOMAIN={domain}\n' if domain else ''))
        # A stand-in certificate authority: the controller asks it for the
        # node's certificates exactly as it would ask the public one.
        tls = self.path / 'tls'
        tls.mkdir()
        ca, certificate, key, _ = create_certificates(tls, 'IP:127.0.0.1')
        self.ports = self.free_ports(3)
        self.authority = Authority(self.path / 'authority', ca, tls / 'ca.key', certificate, key, self.ports[1])
        self.addCleanup(self.authority.close)
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_TLS_CA={ca}\n'
                       f'FORTIS_NATIVE_ACME_DIRECTORY={self.authority.url("/dir")}\n'
                       f'FORTIS_NATIVE_ACME_STATE={self.path / "acme-state"}\nFORTIS_NATIVE_ACME_LOOPBACK=1\n'
                       f'FORTIS_NATIVE_HTTPS=1\nFORTIS_NATIVE_PORT={self.ports[0]}\n'
                       f'FORTIS_NATIVE_HTTP_PORT={self.ports[1]}\n'
                       f'FORTIS_NATIVE_HEALTH_HOST_PORT={self.ports[2]}\n'
                       f'FORTIS_NATIVE_CERTIFICATES={self.certificates}\n'
                       f'FORTIS_NATIVE_ACME_CHALLENGES={self.challenges}\n')

    def generation(self):
        return os.readlink(self.certificates / 'current')

    def subject(self, kind):
        return subprocess.run(['openssl', 'x509', '-in', str(self.certificates / 'current' / (kind + '.pem')),
                               '-noout', '-ext', 'subjectAltName'], capture_output=True, text=True).stdout

    def test_first_install_obtains_address_and_name_certificates(self):
        self.direct_https()
        self.run_action('update', self.release)
        self.assertIn('IP Address:127.0.0.1', self.subject('ip'))
        self.assertIn('DNS:node.example', self.subject('domain'))
        # Asked for as FortisNet, through the unprivileged page server.
        self.assertEqual(self.authority.user_agents, {'FortisNet-Orchestrator/1'})
        self.assertEqual(sorted(self.authority.subjects),
                         ['subject=CN=node.example,OU=FortisNet Node,O=FortisNet',
                          'subject=OU=FortisNet Node,O=FortisNet'])
        self.assertEqual([order['profile'] for order in self.authority.orders], ['shortlived', None])
        page = self.launched('page')
        self.assertEqual(page['listeners'], [f'0.0.0.0:{self.ports[1]}'])
        self.assertEqual(page['config']['process']['user'], {'uid': 10003, 'gid': 10003})
        self.assertIn('network', [entry['type'] for entry in page['config']['linux']['namespaces']])
        self.assertEqual({mount['destination'] for mount in page['config']['mounts']},
                         {'/proc', '/dev', '/page/native-controller', '/acme', '/pages'})
        commands = (self.path / 'signals').read_text()
        self.assertIn('fortis-node-page SIGTERM', commands)
        # Nothing is left behind for the next challenge to trip over, and the
        # keys are readable by the node only.
        self.assertEqual(list(self.challenges.iterdir()), [])
        directory = self.certificates / self.generation()
        self.assertEqual(directory.stat().st_mode & 0o777, 0o500)
        self.assertEqual((directory / 'ip.key').stat().st_mode & 0o777, 0o400)
        self.assertIn('FORTIS_HTTPS_DOMAIN=node.example', self.launched()['config']['process']['env'])
        self.assertEqual((self.path / 'certificate-loads').read_text().splitlines(), [self.generation()])
        self.assertIn('Certificates are current', self.run_action('certificates').stdout)

    def test_two_addresses_are_validated_and_certified(self):
        self.direct_https()
        with self.env_file.open('a') as file:
            file.write('FORTIS_HTTPS_ADDITIONAL_IP=127.0.0.2\n')
        self.run_action('update', self.release)
        ip_order = self.authority.orders[0]
        self.assertEqual([auth['identifier']['value'] for auth in ip_order['authorizations']],
                         ['127.0.0.1', '127.0.0.2'])
        self.assertTrue(self.authority.ready(ip_order))
        self.assertIn('IP Address:127.0.0.1', self.subject('ip'))
        self.assertIn('IP Address:127.0.0.2', self.subject('ip'))
        self.assertIn('DNS:node.example', self.subject('domain'))
        self.assertEqual(list(self.challenges.iterdir()), [])
        self.assertIn('Certificates are current', self.run_action('certificates').stdout)

    def test_operator_can_add_and_remove_an_additional_https_ip(self):
        self.direct_https(domain='')
        self.run_action('update', self.release)
        self.assertEqual(self.run_action('ip', 'list').stdout, 'Primary: 127.0.0.1\n')
        self.run_action('ip', 'add', local='127.0.0.1', success=False)
        self.run_action('ip', 'add', local='https://127.0.0.2', success=False)

        self.run_action('ip', 'add', local='127.0.0.2')
        self.assertEqual(self.run_action('ip', 'list').stdout, 'Primary: 127.0.0.1\nAdditional: 127.0.0.2\n')
        self.assertIn('IP Address:127.0.0.1', self.subject('ip'))
        self.assertIn('IP Address:127.0.0.2', self.subject('ip'))
        self.assertEqual(json.loads(self.published('node.json'))['host']['additionalIp'], '127.0.0.2')
        snapshot = self.run_action('console', 'snapshot').stdout
        self.assertIn('== IPs ==', snapshot)
        self.assertIn('127.0.0.2', snapshot)
        before = self.keeper('state')
        self.run_action('ip', 'add', local='127.0.0.2')
        self.run_action('ip', 'add', local='127.0.0.3', success=False)
        self.run_action('ip', 'remove', local='127.0.0.3', success=False)
        self.assertEqual(self.keeper('state'), before)
        self.run_action('update', self.package('two'))
        self.assertIn('FORTIS_HTTPS_ADDITIONAL_IP=127.0.0.2', self.launched()['config']['process']['env'])

        self.run_action('ip', 'remove', local='127.0.0.2')
        self.assertEqual(self.run_action('ip', 'list').stdout, 'Primary: 127.0.0.1\n')
        self.assertIsNone(json.loads(self.published('node.json'))['host']['additionalIp'])
        self.assertNotIn('FORTIS_HTTPS_ADDITIONAL_IP=127.0.0.2', self.launched()['config']['process']['env'])
        self.assertEqual(self.health()['status'], 200)

    def test_failed_operator_ip_add_restores_primary_service(self):
        self.direct_https(domain='')
        self.run_action('update', self.release)
        self.authority.fail_names.add('127.0.0.2')
        result = self.run_action('ip', 'add', local='127.0.0.2', success=False)
        self.assertIn('previous settings restored', result.stderr)
        self.assertEqual(self.run_action('ip', 'list').stdout, 'Primary: 127.0.0.1\n')
        self.assertFalse((self.root / 'operator-node.env.rollback').exists())
        self.assertEqual(self.health()['status'], 200)

    def test_unreachable_additional_address_does_not_block_primary(self):
        self.direct_https(domain='')
        with self.env_file.open('a') as file:
            file.write('FORTIS_HTTPS_ADDITIONAL_IP=127.0.0.2\n')
        self.authority.fail_names.add('127.0.0.2')
        self.run_action('update', self.release)
        self.assertEqual(len(self.authority.orders), 2)
        self.assertFalse(self.authority.ready(self.authority.orders[0]))
        self.assertTrue(self.authority.ready(self.authority.orders[1]))
        self.assertIn('IP Address:127.0.0.1', self.subject('ip'))
        self.assertNotIn('IP Address:127.0.0.2', self.subject('ip'))
        self.assertEqual(list(self.challenges.iterdir()), [])

    def test_page_server_serves_challenges_and_nothing_else(self):
        # The real program, given one listening socket the way the keeper
        # gives it: no configuration, no other file, no port of its own.
        challenges = self.path / 'page-challenges'
        challenges.mkdir()
        (challenges / 'token_A-1').write_text('token_A-1.thumbprint')
        (self.path / 'secret').write_text('not for the internet')
        (challenges / 'link').symlink_to(self.path / 'secret')
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(8)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        pages = self.path / 'served-pages'
        pages.mkdir()
        first_page = '<!DOCTYPE html><title>first page</title>' + 'x' * 400000  # larger than a socket buffer
        (pages / 'index.html').write_text(first_page)
        (pages / 'health.html').write_text('<!DOCTYPE html><title>health</title>')
        (pages / 'health.json').write_text('{"status":200}\n')
        (pages / 'node.json').write_text('{"schemaVersion":1}\n')

        (pages / 'firewall.html').write_text('<!doctype html><title>Firewall</title>')
        (pages / 'firewall.json').write_text('{"sources":[]}\n')
        (pages / 'firewall-kernel.json').write_text('{"available":false}\n')
        (pages / 'firewall-private.json').write_text('must not be public')
        (pages / 'health.status').write_text(f'200 {int(time.time() * 1000)}\n')
        server = subprocess.Popen([str(ROOT / 'image/files/manage-native-node.sh'), str(challenges), 'page-server',
                                   str(pages)],
                                  env=dict(os.environ, FORTIS_LISTEN_FDS=f'8082={listener.fileno()}'),
                                  pass_fds=[listener.fileno()])
        self.addCleanup(server.wait, 5)
        self.addCleanup(server.terminate)

        def get(target, method='GET'):
            with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                client.sendall(f'{method} {target} HTTP/1.1\r\nHost: x\r\n\r\n'.encode())
                data = b''
                while chunk := client.recv(4096):
                    data += chunk
            head, _, body = data.partition(b'\r\n\r\n')
            return int(head.split()[1]), body.decode()

        self.assertEqual(get('/.well-known/acme-challenge/token_A-1'), (200, 'token_A-1.thumbprint'))
        self.assertEqual(get('/.well-known/acme-challenge/token_A-1', 'HEAD'), (200, ''))
        for target in ('/.well-known/acme-challenge/absent', '/.well-known/acme-challenge/link',
                       '/.well-known/acme-challenge/../secret', '/.well-known/acme-challenge/a/b',
                       '/.well-known/acme-challenge/'):
            self.assertEqual(get(target)[0], 404, target)
        # The orchestrator's pages, whole, with the status the report states.
        self.assertEqual(get('/'), (200, first_page))
        self.assertEqual(get('/?utm=x')[0], 200)
        self.assertEqual(get('/firewall'), (200, '<!doctype html><title>Firewall</title>'))
        self.assertEqual(get('/firewall.json', 'HEAD'), (200, ''))
        self.assertEqual(get('/firewall-kernel.json'), (200, '{"available":false}\n'))
        self.assertNotEqual(get('/firewall-private.json')[0], 200)
        # A retained data volume may still contain reports from an older image.
        for route, file in (('/wireguard', 'wireguard.html'), ('/wireguard.json', 'wireguard.json'),
                            ('/wireguard-history.json', 'wireguard-history.json')):
            (pages / file).write_text('old tunnel statistics')
            self.assertNotEqual(get(route)[0], 200)
            self.assertNotEqual(get(route, 'HEAD')[0], 200)

        self.assertEqual(get('/', 'HEAD'), (200, ''))
        self.assertEqual(get('/health'), (200, '<!DOCTYPE html><title>health</title>'))
        self.assertEqual(get('/health.json'), (200, '{"status":200}\n'))
        self.assertEqual(get('/node.json'), (200, '{"schemaVersion":1}\n'))
        (pages / 'health.status').write_text(f'503 {int(time.time() * 1000)}\n')
        self.assertEqual(get('/health')[0], 503)
        self.assertEqual(get('/health.json'), (503, '{"status":200}\n'))
        # What runs here is a description, not a verdict: 200 whatever the health.
        self.assertEqual(get('/node.json')[0], 200)
        # A healthy report that nobody refreshed for two minutes is not believed.
        (pages / 'health.status').write_text(f'200 {int(time.time() * 1000) - 120000}\n')
        self.assertEqual(get('/health')[0], 503)
        for broken in ('', 'garbage\n', '200\n', '200 soon\n', f'200 {int(time.time() * 1000) + 3600000}\n'):
            (pages / 'health.status').write_text(broken)
            self.assertEqual(get('/health.json')[0], 503, repr(broken))
        # Nothing but those addresses is served from the folder.
        (pages / 'secret.html').write_text('not linked')
        for target in ('/secret.html', '/index.html', '/health.status', '/dashboard', '/v1/networks', '//', '/../x'):
            status, body = get(target)
            self.assertEqual(status, 503, target)
            self.assertIn('https://blockchain.fortisnet.io', body)
        self.assertEqual(get('/', 'POST')[0], 405)
        (pages / 'index.html').unlink()
        self.assertEqual(get('/')[0], 503)
        # A client that connects and says nothing does not hold up the next.
        with socket.create_connection(('127.0.0.1', port), timeout=5):
            self.assertEqual(get('/.well-known/acme-challenge/token_A-1')[0], 200)
        with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
            client.sendall(b'GET /' + b'a' * 8192)
            self.assertEqual(get('/.well-known/acme-challenge/token_A-1')[0], 200)
        server.terminate()
        self.assertEqual(server.wait(5), 0)

    def test_address_only_node_needs_no_name(self):
        self.direct_https(domain=None)
        self.run_action('update', self.release)
        self.assertEqual(len(self.authority.orders), 1)
        self.assertFalse((self.certificates / 'current/domain.pem').exists())
        self.assertFalse(any(value.startswith('FORTIS_HTTPS_DOMAIN=')
                             for value in self.launched()['config']['process']['env']))

    def test_operator_can_add_and_remove_the_https_domain(self):
        self.direct_https(domain=None)
        self.run_action('update', self.release)
        self.assertEqual(self.run_action('domain', 'list').stdout, '')
        ip = f'<dt>Public IP</dt><dd class="endpoint"><a href="https://127.0.0.1:{self.ports[0]}/">127.0.0.1</a></dd>'
        domain_link = (f'<dt>Domain</dt><dd class="endpoint"><a href="https://node.example:{self.ports[0]}/">'
                       'node.example</a></dd>')
        self.assertIn(ip, self.published('index.html'))
        self.assertNotIn('<dt>Domain</dt>', self.published('index.html'))
        for invalid in ('https://node.example', '*.example.org', '127.0.0.1', 'node..example', '-node.example'):
            self.run_action('domain', 'add', local=invalid, success=False)
        self.assertEqual(len(self.authority.orders), 1)

        self.run_action('domain', 'add', local='Node.Example')
        self.assertEqual(self.run_action('domain', 'list').stdout, 'node.example\n')
        self.assertIn('DNS:node.example', self.subject('domain'))
        self.assertIn('IP Address:127.0.0.1', self.subject('ip'))
        self.assertIn('FORTIS_HTTPS_DOMAIN=node.example', self.launched()['config']['process']['env'])
        self.assertEqual(json.loads(self.published('node.json'))['host']['name'], 'node.example')
        footer = self.published('index.html').split('<div class="portrait-foot">', 1)[1].split('</dl>', 1)[0]
        self.assertIn(ip, footer)
        self.assertIn(domain_link, footer)
        before = self.keeper('state')
        self.run_action('domain', 'add', local='node.example')
        self.run_action('domain', 'add', local='other.example', success=False)
        self.run_action('domain', 'remove', local='other.example', success=False)
        self.assertEqual(self.keeper('state'), before)
        self.assertEqual(len(self.authority.orders), 2)
        self.run_action('update', self.package('two'))
        self.assertIn('FORTIS_HTTPS_DOMAIN=node.example', self.launched()['config']['process']['env'])

        self.run_action('domain', 'remove', local='node.example')
        self.assertEqual(self.run_action('domain', 'list').stdout, '')
        self.assertIn(ip, self.published('index.html'))
        self.assertNotIn('<dt>Domain</dt>', self.published('index.html'))
        self.assertTrue(self.node_running())
        self.assertEqual(self.health()['status'], 200)
        self.assertFalse(any(value.startswith('FORTIS_HTTPS_DOMAIN=')
                             for value in self.launched()['config']['process']['env']))

    def test_domain_removal_overrides_provisioning_and_failed_add_restores_ip_service(self):
        self.direct_https()
        self.run_action('update', self.release)
        self.run_action('domain', 'remove', local='node.example')
        self.assertIn('FORTIS_HTTPS_DOMAIN=node.example', self.env_file.read_text())
        self.assertEqual(self.run_action('domain', 'list').stdout, '')
        # A previous certificate can still be on disk. It must never activate
        # another name when that name fails its challenge.
        self.assertIn('DNS:node.example', self.subject('domain'))
        self.authority.fail_names = {'other.example'}
        result = self.run_action('domain', 'add', local='other.example', success=False)
        self.assertIn('previous settings restored', result.stderr)
        self.assertEqual(self.run_action('domain', 'list').stdout, '')
        self.assertEqual(self.health()['status'], 200)
        self.assertFalse(any(value.startswith('FORTIS_HTTPS_DOMAIN=')
                             for value in self.launched()['config']['process']['env']))
        self.assertFalse((self.root / 'operator-node.env.rollback').exists())

    def test_operator_can_save_a_domain_before_startup(self):
        self.direct_https(domain=None)
        self.run_action('domain', 'add', local='node.example')
        self.assertFalse(self.node_running())
        self.assertEqual(self.authority.orders, [])
        self.assertNotIn('<dd class="endpoint">', self.published('index.html'))
        self.run_action('update', self.release)
        self.assertIn('FORTIS_HTTPS_DOMAIN=node.example', self.launched()['config']['process']['env'])
        self.assertIn('DNS:node.example', self.subject('domain'))

    def test_name_that_does_not_point_here_leaves_the_address_serving(self):
        self.direct_https()
        self.authority.fail_names = {'node.example'}
        result = self.run_action('update', self.release)
        self.assertIn('domain: certificate authority reports invalid', result.stderr)
        self.assertIn('the challenge file was not served', result.stderr)
        self.assertNotIn('<dt>Domain</dt>', self.published('index.html'))
        self.assertFalse((self.certificates / 'current/domain.pem').exists())
        self.assertFalse(any(value.startswith('FORTIS_HTTPS_DOMAIN=')
                             for value in self.launched()['config']['process']['env']))
        self.assertTrue(self.node_running())

    def test_renewal_reloads_the_running_node_without_restart(self):
        self.direct_https(domain=None)
        # Issued five days ago for six days: under a third of its life left.
        self.authority.valid_days = (5, 1)
        self.run_action('update', self.release)
        first, pid = self.generation(), self.keeper('state')
        self.authority.valid_days = (0, 6)
        self.assertIn('Certificates renewed', self.run_action('certificates').stdout)
        self.assertNotEqual(self.generation(), first)
        self.assertEqual(self.keeper('state'), pid)
        self.assertIn('fortis-node SIGHUP', (self.path / 'signals').read_text())
        self.assertEqual((self.path / 'certificate-loads').read_text().splitlines(), [first, self.generation()])
        # The serving node answered the challenge itself: the page server ran
        # for the first certificate only.
        runs = [json.loads(line) for line in (self.path / 'commands').read_text().splitlines()]
        self.assertEqual(len([run for run in runs if run[0] == 'run' and run[-1] == 'fortis-node-page']), 1)
        self.assertIn('Certificates are current', self.run_action('certificates').stdout)

    def test_stale_anti_replay_value_is_retried(self):
        self.direct_https(domain=None)
        self.authority.bad_nonce_once = True
        self.run_action('update', self.release)
        self.assertTrue((self.certificates / 'current/ip.pem').exists())

    def test_authority_refusal_is_reported_and_nothing_starts(self):
        self.direct_https(domain=None)
        self.authority.refuse_orders = True
        result = self.run_action('update', self.release, success=False)
        self.assertIn('urn:ietf:params:acme:error:rateLimited', result.stderr)
        self.assertFalse((self.certificates / 'current').exists())
        self.assertFalse(self.node_running())
        self.assertFalse((self.root / 'app/current').exists())

    def test_certificate_for_another_name_is_refused_by_the_administrator_side(self):
        self.direct_https(domain=None)
        self.authority.issue_for = '127.0.0.9'
        result = self.run_action('update', self.release, success=False)
        self.assertIn('not trusted for this name or address', result.stderr)
        self.assertFalse((self.certificates / 'current').exists())

    def test_direct_https_inherits_tls_and_acme_only(self):
        self.direct_https()
        self.run_action('update', self.release)
        launched = self.launched()
        self.assertEqual(launched['listeners'], [f'0.0.0.0:{self.ports[0]}', f'0.0.0.0:{self.ports[1]}',
                                                 f'127.0.0.1:{self.ports[2]}'])
        self.assertIn('FORTIS_LISTEN_FDS=8080=3,8082=4,8081=5', launched['config']['process']['env'])
        mounts = {mount['destination']: mount for mount in launched['config']['mounts']}
        for target in ('/certificates', '/acme'):
            self.assertIn('ro', mounts[target]['options'])
        self.assertTrue(launched['config']['root']['readonly'])

    def sandbox_control(self):
        directory = self.path / 'sandbox-control'
        directory.mkdir(mode=0o755)
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_SANDBOX_CONTROL={directory}\n')
        return directory

    def test_sandbox_control_is_readonly_and_unprivileged(self):
        directory = self.sandbox_control()
        self.run_action('update', self.release)
        config = self.launched()['config']
        mounts = {mount['destination']: mount for mount in config['mounts']}
        self.assertEqual(mounts['/run/fortis-sandbox']['source'], str(directory))
        self.assertIn('ro', mounts['/run/fortis-sandbox']['options'])
        self.assertNotIn('rslave', mounts['/run/fortis-sandbox']['options'])
        self.assertNotIn('rootfsPropagation', config['linux'])
        self.run_action('start')

    def test_sandbox_control_refuses_writable_and_symlink_directories(self):
        directory = self.sandbox_control()
        directory.chmod(0o777)
        self.run_action('update', self.release, success=False)
        directory.chmod(0o755)
        directory.rmdir()
        directory.symlink_to(self.database, target_is_directory=True)
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def sandbox_spool(self):
        directory = self.path / 'sandbox-spool'
        directory.mkdir(mode=0o700)
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_SANDBOX_SPOOL={directory}\n')
        return directory

    def test_sandbox_spool_is_the_nodes_one_writable_sandbox_mount(self):
        self.sandbox_control()
        directory = self.sandbox_spool()
        self.run_action('update', self.release)
        mounts = {mount['destination']: mount for mount in self.launched()['config']['mounts']}
        self.assertEqual(mounts['/var/lib/fortis-sandbox-spool']['source'], str(directory))
        self.assertIn('rw', mounts['/var/lib/fortis-sandbox-spool']['options'])
        self.assertTrue({'nosuid', 'nodev'} <= set(mounts['/var/lib/fortis-sandbox-spool']['options']))
        self.assertIn('ro', mounts['/run/fortis-sandbox']['options'])

    def test_sandbox_spool_refuses_shared_symlinked_and_uncontrolled_directories(self):
        directory = self.sandbox_spool()
        # A spool without the control directory has no broker to read it.
        self.run_action('update', self.release, success=False)
        self.sandbox_control()
        directory.chmod(0o750)
        self.run_action('update', self.release, success=False)
        directory.rmdir()
        directory.symlink_to(self.database, target_is_directory=True)
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_sandbox_report_says_when_the_sandbox_is_not_installed(self):
        self.run_action('update', self.release)
        report = json.loads(self.published('sandbox.json'))
        self.assertEqual((report['installed'], report['available']), (False, False))
        self.assertNotIn('report', report)
        self.assertIn('<h1>Sandbox</h1>', self.published('sandbox.html'))
        self.assertNotIn('z-index:-', self.published('sandbox.html'))

    def sandbox_tool(self, body):
        tool, policy = self.path / 'fortis-sandbox', self.path / 'sandbox-policy.json'
        tool.write_text('#!/bin/sh\n' + body)
        tool.chmod(0o755)
        policy.write_text('{}')
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_SANDBOX_TOOL={tool}\nFORTIS_NATIVE_SANDBOX_POLICY={policy}\n')
        return policy

    def test_sandbox_report_publishes_the_managers_totals(self):
        totals = {'schemaVersion': 1, 'ready': True, 'isolation': 'gvisor', 'bundles': True,
                  'limits': {'maxJobs': 8}, 'used': {'jobs': 1}, 'states': {'running': 1}}
        policy = self.sandbox_tool(f'[ "$1" = "{self.path}/sandbox-policy.json" ] && [ "$2" = report ] && '
                                   f"printf '%s\\n' '{json.dumps(totals)}'\n")
        self.assertTrue(policy.exists())
        self.run_action('update', self.release)
        report = json.loads(self.published('sandbox.json'))
        self.assertEqual((report['installed'], report['available'], report['report']), (True, True, totals))

    def test_sandbox_report_withholds_what_is_not_a_report(self):
        self.sandbox_tool("printf 'not json\\n'\n")
        self.run_action('update', self.release)
        report = json.loads(self.published('sandbox.json'))
        self.assertEqual((report['installed'], report['available']), (True, False))
        self.assertNotIn('report', report)

    def test_sandbox_commands_are_checked_before_anything_runs(self):
        marker = self.path / 'ran'
        self.sandbox_tool(f'touch {marker}\n')
        command = [str(ROOT / 'image/files/manage-native-node.sh'), str(self.config), 'sandbox']
        for arguments, message in ((['bogus'], 'usage: fortis sandbox'), (['job'], 'usage: fortis sandbox'),
                                   (['job', '../escape'], 'invalid sandbox job ID'),
                                   (['output', 'job-a', 'x'], 'invalid bounded integer'),
                                   (['status', 'extra'], 'usage: fortis sandbox')):
            result = subprocess.run(command + arguments, env=self.environment, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(result.returncode, 0, arguments)
            self.assertIn(message, result.stderr, arguments)
        if os.geteuid() != 0:
            result = subprocess.run(command + ['jobs'], env=self.environment, capture_output=True, text=True, timeout=20)
            self.assertIn('sandbox administration requires root', result.stderr)
        self.assertFalse(marker.exists())

    def test_direct_https_requires_consistent_environment(self):
        self.direct_https()
        self.env_file.write_text(self.env_file.read_text().replace('FORTIS_HTTPS_CERT_DIR=/certificates',
                                                                 'FORTIS_HTTPS_CERT_DIR=/data'))
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_tls_environment_cannot_silently_run_in_proxy_mode(self):
        with self.env_file.open('a') as file:
            file.write('FORTIS_HTTPS_CERT_DIR=/certificates\n')
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_invalid_or_unconfigured_health_forward_refused(self):
        original = self.config.read_text()
        for value in ['text', '999999', '8080', '8081']:
            self.config.write_text(original + f'FORTIS_NATIVE_HEALTH_HOST_PORT={value}\n')
            self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def test_storage_failure_is_not_readiness(self):
        (self.path / 'storage-fails').touch()
        self.run_action('update', self.release, success=False)
        self.assertFalse((self.root / 'app/current').exists())

    def public_state(self):
        return json.loads((self.root / 'deployment/public/current.json').read_text())

    def test_hash_history_and_serving_intervals(self):
        self.run_action('update', self.release)
        first = self.public_state()['current']
        self.assertEqual(first['sha256'], hashlib.sha256((self.release / 'fortis-node').read_bytes()).hexdigest())
        self.run_action('update', self.package('two'))
        current = self.public_state()['current']
        self.assertNotEqual(first['deploymentId'], current['deploymentId'])
        rows = json.loads((self.root / 'deployment/public/history-0.json').read_text())['records']
        prior = next(row for row in rows if row['deploymentId'] == first['deploymentId'])
        self.assertIsNotNone(prior['trafficDisabledAtMs'])
        self.assertIsNotNone(prior['drainedAtMs'])
        self.assertTrue(prior['timeUncertain'])
        self.assertEqual(current['phase'], 'stable')

    def test_signed_source_provenance(self):
        text = (self.release / 'manifest').read_text().replace('format=1', 'format=2')
        text += 'source_commit=' + 'a'*40 + '\nbuild_inputs_sha256=' + 'b'*64 + '\n'
        (self.release / 'manifest').write_text(text)
        self.sign(self.release)
        self.run_action('update', self.release)
        self.assertEqual(self.public_state()['current']['sourceCommit'], 'a'*40)

    def test_v2_restart_verifies_snapshot_before_publishing_serving_row(self):
        text = (self.release / 'manifest').read_text().replace('format=1', 'format=2')
        (self.release / 'manifest').write_text(text + 'source_commit=' + 'a'*40 + '\nbuild_inputs_sha256=' + 'b'*64 + '\n')
        self.sign(self.release)
        self.run_action('update', self.release)
        first = self.public_state()['current']
        self.run_action('stop')
        self.assertIsNone(self.public_state()['current'])
        self.run_action('start')
        current = self.public_state()['current']
        self.assertEqual(current['phase'], 'stable')
        self.assertEqual(current['sha256'], first['sha256'])
        self.assertGreater(current['instanceId'], first['instanceId'])
        self.assertIsNone(self.public_state()['candidate'])

    def test_v2_restart_rejects_managed_snapshot_from_wrong_mount(self):
        text = (self.release / 'manifest').read_text().replace('format=1', 'format=2')
        (self.release / 'manifest').write_text(text + 'source_commit=' + 'a'*40 + '\nbuild_inputs_sha256=' + 'b'*64 + '\n')
        self.sign(self.release)
        self.run_action('update', self.release)
        self.run_action('stop')
        (self.path / 'wrong-metadata').touch()
        result = self.run_action('start', success=False)
        self.assertIn('readiness failed', result.stderr)
        self.assertIsNone(self.public_state()['current'])

    def test_unverified_upload_is_recorded_without_claiming_signature(self):
        (self.release / 'manifest.sig').unlink()
        self.run_action('update', self.release, success=False)
        page = json.loads((self.root / 'deployment/public/history-0.json').read_text())
        self.assertFalse(page['records'][0]['signatureVerified'])
        self.assertIsNone(page['records'][0]['sha256'])
        self.assertIsNone(page['records'][0]['trafficEnabledAtMs'])

    def test_quarantine_requires_explicit_retry(self):
        self.run_action('update', self.release)
        two = self.package('two')
        (self.path / 'fail-target').write_text('releases/two')
        self.run_action('update', two, success=False)
        (self.path / 'fail-target').unlink()
        self.run_action('update', two, success=False)
        self.assertEqual(self.selected(), 'releases/one')
        self.run_action('retry', two)
        self.assertEqual(self.selected(), 'releases/two')

    def test_corrupt_ledger_refuses_promotion_without_stopping_worker(self):
        self.run_action('update', self.release)
        (self.root / 'deployment/head').write_text('corrupt')
        before = (self.path / 'commands').read_text()
        self.run_action('update', self.package('two'), success=False)
        self.assertEqual((self.path / 'commands').read_text(), before)
        self.assertTrue(self.node_running())

    def observation(self, *, timeout=8):
        self.run_action('update', self.release)
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_OBSERVE_SECONDS=1\nFORTIS_NATIVE_MIN_REQUESTS=10\nFORTIS_NATIVE_OBSERVE_TIMEOUT_SECONDS={timeout}\n')

    def test_node_regression_rolls_back_after_consecutive_observations(self):
        self.observation()
        (self.path / 'incident-kind').write_text('node')
        self.run_action('update', self.package('two'), success=False)
        self.assertEqual(self.selected(), 'releases/one')
        rows = json.loads((self.root / 'deployment/public/history-0.json').read_text())['records']
        failed = next(row for row in rows if row['version']=='two')
        self.assertEqual(failed['reason'], 'node-regression')

    def test_provider_failures_do_not_blame_the_release(self):
        self.observation()
        (self.path / 'incident-kind').write_text('third_party')
        self.run_action('update', self.package('two'))
        self.assertEqual(self.selected(), 'releases/two')
        self.assertEqual(self.public_state()['current']['providerEvents'], 3)

    def test_missing_traffic_does_not_establish_success(self):
        self.observation(timeout=3)
        (self.path / 'no-traffic').touch()
        self.run_action('update', self.package('two'), success=False)
        self.assertEqual(self.selected(), 'releases/one')
        rows = json.loads((self.root / 'deployment/public/history-0.json').read_text())['records']
        self.assertEqual(next(r for r in rows if r['version']=='two')['reason'], 'insufficient-evidence')

    def test_configuration_is_data_not_shell(self):
        marker = self.path / 'must-not-exist'
        with self.config.open('a') as file:
            file.write(f'FORTIS_NATIVE_ROOT=$(touch {marker})\n')
        self.run_action('update', self.release, success=False)
        self.assertFalse(marker.exists())

    def test_supervisor_shutdown_waits_for_active_update_recovery(self):
        import signal
        import time
        self.observation(timeout=4)
        (self.path / 'no-traffic').touch()
        two = self.package('two')
        update = subprocess.Popen([str(ROOT / 'image/files/manage-native-node.sh'), str(self.config), 'update', str(two)],
                                  env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        service = None
        try:
            deadline = time.monotonic()+12
            while time.monotonic()<deadline:
                state = self.public_state()
                if state['candidate'] and state['candidate']['phase']=='observing':
                    break
                if update.poll() is not None:
                    self.fail('update ended before its observation window')
                time.sleep(.05)
            else:
                self.fail('candidate did not reach observation')
            service = subprocess.Popen([str(ROOT / 'image/files/run-native-service.sh'), str(self.config)],
                                       env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            time.sleep(.2)
            service.send_signal(signal.SIGTERM)
            update.communicate(timeout=15)
            output, errors = service.communicate(timeout=15)
            self.assertNotEqual(update.returncode, 0)
            self.assertEqual(service.returncode, 0, errors.decode())
            self.assertEqual(self.selected(), 'releases/one')
            self.assertFalse(self.node_running())
            self.assertIsNone(self.public_state()['current'])
        finally:
            for process in (update, service):
                if process is not None and process.poll() is None:
                    process.kill(); process.communicate()


def run_parallel():
    # Each worker owns its signing fixture, temporary roots and loopback ports.
    # Pass explicit test IDs to fresh interpreters so failures propagate through
    # unittest and no case can be silently lost at the partition boundary.
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    names = [case.id().removeprefix('__main__.') for group in suite for case in group]
    if not names or len(names) != suite.countTestCases() or len(set(names)) != len(names):
        raise RuntimeError('Expected unique native update tests')
    workers = min(4, os.cpu_count() or 1, len(names))
    batches = [names[i::workers] for i in range(workers)]
    print(f'Running {len(names)} native update cases across {workers} processes', flush=True)

    def run(worker, batch):
        result = subprocess.run([sys.executable, __file__, *batch], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=dict(os.environ, FORTIS_TEST_WORKER=str(worker)))
        sys.stdout.buffer.write(result.stdout)
        return result.returncode

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(run, range(workers), batches))
    return int(any(results))


if __name__ == '__main__':
    if len(sys.argv) == 1 and os.environ.get('FORTIS_VERIFY_CONTAINER') == '1':
        sys.exit(run_parallel())
    unittest.main()
