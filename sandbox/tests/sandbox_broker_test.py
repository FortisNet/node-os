#!/usr/bin/env python3
"""Real node (UID 10001) -> root local broker -> real gVisor. Disposable Linux only."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time


APPLICATION = b'''"""An application that is its own web server: every path below its prefix is its own."""
import json, os, socketserver
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path == '/sum':
            query = parse_qs(url.query)
            return self.reply(200, {'sum': int(query['a'][0]) + int(query['b'][0]), 'caller': self.headers.get('Fortis-Caller')})
        if url.path == '/outside':
            import socket
            try: socket.create_connection(('1.1.1.1', 80), 2); return self.reply(200, {'network': True})
            except OSError as error: return self.reply(200, {'network': False, 'error': type(error).__name__})
        self.reply(404, {'error': 'no such page in this application'})
    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def address_string(self): return 'node'
    def log_message(self, *args): pass

class Server(socketserver.UnixStreamServer):
    def get_request(self):
        return super().get_request()[0], ('node', 0)

Server('/run/app/http.sock', Handler).serve_forever()
'''


def python_image(image='python-v1'):
    """A runtime image made from this container's Python: the interpreter, its library and what they load."""
    root = Path('/opt/fortis-sandboxes/images') / image / 'rootfs'
    for directory in ('', 'proc', 'tmp', 'dev', 'work', 'run/app', 'usr/bin', 'usr/lib'):
        (root / directory).mkdir(parents=True, exist_ok=True)
    for link in ('lib', 'lib64', 'bin'):
        if os.path.islink('/' + link): (root / link).symlink_to(os.readlink('/' + link))
    python = os.path.realpath(sys.executable)
    shutil.copyfile(python, root / 'usr/bin/python3')
    version = f'python{sys.version_info.major}.{sys.version_info.minor}'
    shutil.copytree(f'/usr/lib/{version}', root / 'usr/lib' / version, symlinks=True,
                    ignore=shutil.ignore_patterns('__pycache__', 'test', 'tests', 'idlelib', 'tkinter', 'config-*',
                                                  'dist-packages', 'site-packages'))
    for line in subprocess.check_output(['ldd', python], text=True).splitlines():
        parts = line.split()
        library = parts[2] if '=>' in parts and len(parts) > 2 else parts[0] if parts[0].startswith('/') else None
        for name in ({os.path.realpath(library), '/usr' + library if library.startswith('/lib') else library}
                     if library else ()):
            target = root / name.lstrip('/'); target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists(): shutil.copyfile(os.path.realpath(library), target)
    (root / 'bundle').write_bytes(b'')
    # An approved image is the administrator's and cannot be written: the manager refuses any other.
    for path in root.rglob('*'):
        if not path.is_symlink(): path.chmod(0o555 if path.is_dir() or os.access(path, os.X_OK) or '/lib' in str(path) else 0o444)
    (root / 'usr/bin/python3').chmod(0o555)


def main():
    assert os.environ.get('FORTIS_DISPOSABLE_SANDBOX_TEST') == '1'
    assert Path('/.dockerenv').exists() and os.geteuid() == 0
    assert Path('/proc/self/cgroup').read_text().strip() == '0::/'
    manager, node = map(lambda x: str(Path(x).resolve()), sys.argv[1:3])
    cg = Path('/sys/fs/cgroup'); (cg / 'test-control').mkdir()
    for pid in (cg / 'cgroup.procs').read_text().split():
        try: (cg / 'test-control/cgroup.procs').write_text(pid)
        except ProcessLookupError: pass
    (cg / 'cgroup.subtree_control').write_text('+cpu +memory +pids')
    for registry in ['/etc/subuid', '/etc/subgid']:
        Path(registry).write_text('fortis-sandbox:1048576:131072\n')
    root = Path('/opt/fortis-sandboxes/images/fixture/rootfs')
    for directory in ['', 'bin', 'proc', 'tmp', 'dev', 'work']: (root / directory).mkdir(parents=True, exist_ok=True)
    shutil.copyfile('/sandbox-payload', root / 'bin/probe'); (root / 'bin/probe').chmod(0o555)
    shutil.copyfile('/bin/busybox', root / 'bin/busybox'); (root / 'bin/busybox').chmod(0o555)
    (root / 'bin/sh').symlink_to('busybox')
    (root / 'bundle').write_bytes(b''); (root / 'bundle').chmod(0o444)
    # Where the node leaves an agent's program: its own directory, which the broker only reads.
    spool = Path('/var/lib/fortis-sandbox-spool'); spool.mkdir(mode=0o700); os.chown(spool, 10001, 10001)
    python_image()
    policy = Path('/root/policy.json'); runtime = Path('/usr/local/bin/runsc')
    policy.write_text(json.dumps({'schemaVersion':1,'runtimeSha256':hashlib.sha256(runtime.read_bytes()).hexdigest(),
                                 'maxJobs':2,'cpuBudgetMillicores':2000,'memoryBudgetMiB':1024,
                                 'spoolRoot':str(spool),'maxBundleMiB':1,'maxWorkMiB':16,'diskBudgetMiB':64,
                                 'retainJobs':3,'endpointRoot':'/run/fortis-sandbox/apps','programStoreMiB':8}))
    policy.chmod(0o600)
    endpoint = Path('/run/fortis-sandbox/node.sock'); endpoint.parent.mkdir(mode=0o755)
    apps = endpoint.parent / 'apps'; apps.mkdir(mode=0o750); os.chown(apps, 0, 10001)
    jobs = Path('/var/lib/fortis-sandboxes/jobs')
    checks = []

    def admin(*args):
        r = subprocess.run([manager, str(policy), *args], capture_output=True, text=True, timeout=40)
        assert r.returncode == 0, r
        return r

    def command(*args, uid=10001, code=0, sock=endpoint):
        r = subprocess.run([node, 'sandbox', str(sock), *map(str,args)], user=uid, group=uid, extra_groups=[],
                           capture_output=True, text=True, timeout=8)
        assert r.returncode == code, (args,r)
        assert 'private-' not in r.stderr
        if r.stdout:
            body = json.loads(r.stdout)
            assert 'ownerUid' not in body and 'requestHash' not in body and 'args' not in body
            return body
        return None

    def spec(job, mode='cpu', **extra):
        p = Path('/tmp') / (job+'.json')
        p.write_text(json.dumps({'schemaVersion':1,'id':job,'image':'fixture','args':['/bin/probe',mode],
                                 'timeoutSeconds':30} | extra)); p.chmod(0o644)
        return p

    def record(job): return json.loads((jobs/job/'record').read_text().splitlines()[0])

    def wait(job, states):
        end = time.monotonic()+12
        while time.monotonic()<end:
            try:
                r=record(job)
                if r['state'] in states: return r
            except FileNotFoundError: pass
            time.sleep(.05)
        raise AssertionError((job,record(job)))

    def spawn_broker():
        p=subprocess.Popen([manager,str(policy),'broker',str(endpoint),'10001'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        end=time.monotonic()+5
        while time.monotonic()<end:
            if p.poll() is not None: raise AssertionError(p.communicate())
            if endpoint.exists():
                try:
                    command('status','absent',code=1)
                    return p
                except AssertionError: pass
            time.sleep(.03)
        raise AssertionError('broker did not start')

    def raw(packet, uid=10001, delay=False, binary=False):
        script = '''import socket,sys,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(5);s.connect(sys.argv[1]);s.sendall(bytes.fromhex(sys.argv[2]))
if sys.argv[3]=='1':time.sleep(2.5)
else:s.shutdown(socket.SHUT_WR)
b=b''
while True:
 try:x=s.recv(8192)
 except ConnectionResetError:break
 if not x:break
 b+=x
print(b.hex())'''
        r=subprocess.run([sys.executable,'-c',script,str(endpoint),packet.hex(),str(int(delay))],
                         user=uid,group=uid,extra_groups=[],capture_output=True,text=True,timeout=7)
        assert r.returncode==0,r
        data=bytes.fromhex(r.stdout.strip());assert data[:5]==b'FSB1\x01' and len(data)>=12,data
        assert struct.unpack('!I',data[8:12])[0]==len(data)-12
        if binary and data[5]==0:
            # An output reply: one JSON line, then the job's raw bytes.
            line,_,rest=data[12:].partition(b'\n')
            return data[5],json.loads(line),rest
        return data[5],json.loads(data[12:])

    def frame(op,body): return b'FSB1\x00'+bytes([op,0,0])+struct.pack('!I',len(body))+body

    admin('init')
    supervisor=subprocess.Popen([manager,str(policy),'supervise'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    time.sleep(.3)
    broker=spawn_broker()
    try:
        # This invokes the actual production entry point, not a fake client.
        p=spec('owned')
        accepted=command('start',p);assert accepted['id']=='owned'
        wait('owned',{'running'})
        assert record('owned')['ownerUid']==10001
        again=command('start',p);assert again['createdAtMs']==accepted['createdAtMs']
        changed=spec('owned','fail');assert command('start',changed,code=1)['error']=='conflict'
        command('status','owned',uid=10002,code=2)
        # Even if DAC is accidentally widened, kernel peer authentication rejects another UID.
        endpoint.chmod(0o666)
        assert raw(frame(2,b'owned'),uid=10002)[0]==4
        endpoint.chmod(0o600)
        command('stop','owned');wait('owned',{'cancelled'});command('stop','owned')
        checks += ['actual-node-unprivileged-start-status-stop','durable-owner','idempotent-start','conflicting-id',
                   'unauthorized-uid-dac','unauthorized-uid-peercred','idempotent-stop','sanitized-replies']
        # Concurrent callers share one durable idempotent execution, never duplicate admission.
        same=spec('concurrent')
        with ThreadPoolExecutor(max_workers=6) as pool:
            replies=list(pool.map(lambda _: command('start',same),range(6)))
        assert len({reply['createdAtMs'] for reply in replies})==1
        wait('concurrent',{'running'})
        command('start',spec('capacity'));wait('capacity',{'running'})
        assert command('start',spec('over-capacity'),code=1)['error']=='busy'
        assert not (jobs/'over-capacity').exists()
        with ThreadPoolExecutor(max_workers=6) as pool:
            replies=list(pool.map(lambda _: command('stop','concurrent'),range(6)))
        wait('concurrent',{'cancelled'})
        command('stop','capacity');wait('capacity',{'cancelled'})
        # Terminal ids stay terminal; retry cannot restart a completed/cancelled job.
        assert command('start',same)['state']=='cancelled'
        fifo=Path('/tmp/not-a-spec');os.mkfifo(fifo,0o644)
        command('start',fifo,code=2);fifo.unlink()
        checks += ['concurrent-idempotent-start','concurrent-idempotent-stop','bounded-admission',
                   'terminal-id-not-reexecuted','nonregular-spec-refused-without-blocking']
        # An agent's own program, start to finish: the node leaves the file in
        # the spool, starts it with a work disk and rolling output, reads the
        # output while it runs, buys more time, and deletes the job afterwards.
        code,features=raw(frame(7,b'features'))
        assert code==0 and features['operations']==[1,2,3,4,5,6,7] and features['requestVersions']==[1,2]
        assert features['bundles'] and features['limits']['maxWorkMiB']==16 and features['limits']['minMemoryMiB']==128
        assert features['used']['jobs']==0 and features['outputChunkBytes']==65536
        assert raw(frame(7,b'other'))[0]==6
        program=b'#!/bin/sh\necho started > /work/state\ni=0\nwhile :; do echo "tick $i $(cat /work/state)"; i=$((i+1)); done\n'
        leave=subprocess.run([sys.executable,'-c','import sys;open(sys.argv[1],"wb").write(sys.stdin.buffer.read())',
                              str(spool/'app')],input=program,user=10001,group=10001,extra_groups=[],timeout=5)
        assert leave.returncode==0
        app=spec('app',schemaVersion=2,args=['/bundle'],bundleSha256=hashlib.sha256(program).hexdigest(),bundleMiB=1,
                 workMiB=16,outputMode='rolling',outputLimitBytes=4096,outputRateBytesPerSecond=8192,timeoutSeconds=3)
        assert command('start',app)['outputMode']=='rolling'
        wait('app',{'running'});assert not (spool/'app').exists()
        assert raw(frame(6,b'app'))[0]==3  # A running job cannot be removed.
        code,extended=raw(frame(5,b'app 7'));assert code==0 and extended['timeoutSeconds']==7,extended
        assert raw(frame(5,b'app 7'))[0]==0 and raw(frame(5,b'app 5'))[0]==3 and raw(frame(5,b'app 3601'))[0]==6
        assert raw(frame(5,b'app'))[0]==6 and raw(frame(5,b'app x'))[0]==6 and raw(frame(4,b'app -1'))[0]==6
        position,skipped,lines,state=0,0,[],'running'
        end=time.monotonic()+20
        while time.monotonic()<end:
            code,head,data=raw(frame(4,b'app %d'%position),binary=True)
            assert code==0 and head['from']+len(data)==head['to'] and head['from']==position+head['skipped'],head
            if head['skipped']: lines=[]  # Output fell out of the window; what follows is not adjacent.
            skipped+=head['skipped'];position=head['to'];state=head['state']
            lines+=data.decode().splitlines(keepends=True)
            if state!='running' and head['to']==head['total']: break
            if not data: time.sleep(.2)
        finished=wait('app',{'timed_out'})
        assert state=='timed_out' and finished['reason']=='deadline' and finished['outputBytes']==position
        assert finished['finishedAtMs']-finished['createdAtMs']>=6900,finished
        # The reader kept up with a rate-limited program, so nothing was lost and the lines are in order.
        ticks=[int(line.split()[1]) for line in ''.join(lines).splitlines()[1:-1]]
        assert len(ticks)>20 and ticks==list(range(ticks[0],ticks[0]+len(ticks))),ticks[:5]
        assert all(line.endswith('started') for line in ''.join(lines).splitlines()[1:-1])
        code,head,data=raw(frame(4,b'app 0'),binary=True);assert head['skipped']==finished['outputDroppedBytes']>0
        assert raw(frame(5,b'app 9'))[0]==3  # Time cannot be added to a job that has ended.
        assert raw(frame(6,b'app'))==(0,{'removed':True}) and not (jobs/'app').exists()
        assert command('status','app',code=1)['error']=='not_found' and raw(frame(4,b'app 0'))[0]==2
        # A bundle the request does not name is never run.
        subprocess.run([sys.executable,'-c','import sys;open(sys.argv[1],"wb").write(b"#!/bin/sh\\necho forged\\n")',
                        str(spool/'forged')],user=10001,group=10001,extra_groups=[],timeout=5,check=True)
        command('start',spec('forged',schemaVersion=2,args=['/bundle'],bundleSha256='0'*64,bundleMiB=1))
        assert wait('forged',{'failed'})['reason']=='bundle_mismatch' and not (jobs/'forged/output.log').exists()
        assert raw(frame(6,b'forged'))[0]==0
        checks += ['features','bundle-through-spool','live-output-polling','deadline-extension','rolling-window',
                   'remove-finished','forged-bundle-refused']
        # The same operations through the node's own command, when this node has them.
        def direct(*args):
            return subprocess.run([node,'sandbox',str(endpoint),*map(str,args)],user=10001,group=10001,
                                  extra_groups=[],capture_output=True,timeout=8)
        if direct('features').returncode==0:
            assert json.loads(direct('features').stdout)['operations']==[1,2,3,4,5,6,7]
            command('start',spec('cli','chatty',schemaVersion=2,outputMode='rolling',outputLimitBytes=65536,
                                 outputRateBytesPerSecond=4096,timeoutSeconds=5))
            wait('cli',{'running'})
            assert command('extend','cli',40)['timeoutSeconds']==40
            command('extend','cli',39,code=1);command('extend','cli',code=2);command('remove','cli',code=1)
            end=time.monotonic()+10
            while time.monotonic()<end:
                reply=direct('output','cli');assert reply.returncode==0,reply
                line,_,data=reply.stdout.partition(b'\n')
                if len(data)>=64: break
                time.sleep(.2)
            head=json.loads(line)
            assert head['from']==0 and head['to']==len(data) and data.startswith(b'line 0000000000\nline 0000000001\n')
            later=direct('output','cli',32);assert later.stdout.partition(b'\n')[2].startswith(b'line 0000000002\n')
            assert command('stop','cli')['id']=='cli';wait('cli',{'cancelled'})
            assert command('remove','cli')=={'removed':True} and not (jobs/'cli').exists()
            assert direct('output','cli').returncode==1
            checks.append('node-command-output-extend-remove-features')
        else:
            checks.append('node-command-predates-output-extend-remove-features')
        # A Python application behind an address. It runs in a shared runtime
        # image, listens on a Unix socket and has no network; the node calls it.
        if b'Fortis-Caller' in Path(node).read_bytes():
            def leave(name,data):
                subprocess.run([sys.executable,'-c','import sys;open(sys.argv[1],"wb").write(sys.stdin.buffer.read())',
                                str(spool/name)],input=data,user=10001,group=10001,extra_groups=[],timeout=5,check=True)
            def call(job,method,target):
                reply=direct('call',job,method,target)
                if reply.returncode: return None,None
                head,_,body=reply.stdout.partition(b'\r\n\r\n')
                return int(head.split()[1]),json.loads(body)
            application=dict(schemaVersion=2,image='python-v1',args=['/usr/bin/python3','/bundle'],bundleMiB=1,
                             bundleSha256=hashlib.sha256(APPLICATION).hexdigest(),memoryLimitMiB=128,
                             cpuLimitMillicores=500,httpEndpoint=True,timeoutSeconds=120)
            leave('web',APPLICATION)
            assert command('start',spec('web',**application))['httpEndpoint'] is True
            end=time.monotonic()+40
            while time.monotonic()<end and call('web','GET','/sum?a=2&b=40')[0]!=200: time.sleep(.25)
            assert call('web','GET','/sum?a=2&b=40')==(200,{'sum':42,'caller':'local'})
            assert call('web','GET','/missing')==(404,{'error':'no such page in this application'})
            assert call('web','GET','/outside')[1]['network'] is False
            # The same program again, by its hash alone: nothing is left in the spool for it.
            assert not (spool/'web-two').exists()
            command('start',spec('web-two',**application))
            end=time.monotonic()+40
            while time.monotonic()<end and call('web-two','GET','/sum?a=1&b=1')[0]!=200: time.sleep(.25)
            assert call('web-two','GET','/sum?a=1&b=1')==(200,{'sum':2,'caller':'local'})
            # An application cannot aim the node at another application or at the broker:
            # what is at its socket's name must be a socket of its own.
            trick=b'''import os,time
os.symlink('../web/http.sock','/run/app/http.sock')
time.sleep(60)
'''
            leave('trick',trick)
            command('stop','web-two');wait('web-two',{'cancelled'})
            command('start',spec('trick',**(application|{'bundleSha256':hashlib.sha256(trick).hexdigest()})))
            end=time.monotonic()+40
            while time.monotonic()<end and not (apps/'trick/http.sock').is_symlink(): time.sleep(.25)
            assert (apps/'trick/http.sock').is_symlink() and os.readlink(apps/'trick/http.sock')=='../web/http.sock'
            assert call('trick','GET','/sum?a=2&b=40')==(None,None)
            assert call('web','GET','/sum?a=2&b=40')[0]==200
            for job in ('web','trick'): command('stop',job);wait(job,{'cancelled'})
            assert call('web','GET','/sum?a=2&b=40')==(None,None) and not any(apps.iterdir())
            for job in ('web','web-two','trick'): assert raw(frame(6,job.encode()))[0]==0
            checks += ['python-application-called-by-the-node','program-reused-by-hash','application-has-no-network',
                       'socket-link-refused','endpoint-gone-with-the-job']
        else:
            checks.append('node-command-predates-call')
        # Invalid frames and attempts to request host capabilities do not start jobs.
        for packet in [b'BAD1\0\x01\0\0'+struct.pack('!I',1)+b'x',frame(9,b'x'),
                       b'FSB1\0\x01\0\0'+struct.pack('!I',2**32-1),frame(2,b'../owned'),
                       frame(1,b'{"schemaVersion":1,"id":"private-bad","image":"fixture","args":["/bin/probe","cpu"],"mounts":[]}'),
                       frame(1,b'{}')+b'extra']:
            assert raw(packet)[0]==6,packet
        assert not (jobs/'private-bad').exists()
        assert raw(b'FSB1',delay=True)[0]==6
        checks += ['bad-version-opcode-length','path-traversal','unknown-capabilities','trailing-data','slow-client-deadline']
        # Root/admin jobs cannot be read or stopped by the node principal.
        legacy=spec('admin-job')
        root_manager=subprocess.Popen([manager,str(policy),'run',str(legacy)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        wait('admin-job',{'running'})
        assert command('status','admin-job',code=1)['error']=='not_found'
        assert command('stop','admin-job',code=1)['error']=='not_found'
        assert not (jobs/'admin-job/cancel').exists()
        admin('stop','admin-job');root_manager.communicate(timeout=30)
        checks.append('admin-jobs-not-authorized')
        # Broker death leaves bounded jobs monitorable by a fresh authenticated broker.
        p=spec('restart')
        command('start',p);wait('restart',{'running'})
        broker.kill();broker.communicate(timeout=10)
        broker=spawn_broker()
        assert command('status','restart')['id']=='restart'
        # Only the newest finished jobs are kept: admitting this one deleted the oldest.
        assert not (jobs/'owned').exists() and command('status','owned',code=1)['error']=='not_found'
        command('stop','restart');assert wait('restart',{'cancelled'})['reason']=='requested'
        checks.append('history-pruned')
        checks += ['broker-crash-restart','no-inherited-broker-lock','durable-reconnect-control']
        # Reject a fake non-root listener, without sending it request data.
        fake=endpoint.with_name('fake.sock')
        fake_script='''import socket,os,sys,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.bind(sys.argv[1]);os.chmod(sys.argv[1],0o600);os.setgroups([]);os.setgid(10001);os.setuid(10001);s.listen()
c,_=s.accept();print(len(c.recv(100)),flush=True)'''
        fake_server=subprocess.Popen([sys.executable,'-c',fake_script,str(fake)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        end=time.monotonic()+3
        while not fake.exists() and time.monotonic()<end: time.sleep(.02)
        os.chown(fake,10001,0)
        command('status','owned',sock=fake,code=2)
        out,err=fake_server.communicate(timeout=5);assert fake_server.returncode==0 and out.strip()=='0',(out,err)
        fake.unlink();checks.append('mutual-auth-fake-server-rejected-before-send')
        # The node has no authority to edit protected records or cgroup settings.
        denied=subprocess.run([sys.executable,'-c',"open('/var/lib/fortis-sandboxes/jobs/restart/record').read()"],
                              user=10001,group=10001,extra_groups=[],capture_output=True)
        assert denied.returncode!=0;checks.append('node-cannot-read-private-state')
        command('start',spec('shutdown'));wait('shutdown',{'running'})
        broker.terminate();out,err=broker.communicate(timeout=25);assert broker.returncode==0,(out,err)
        assert wait('shutdown',{'cancelled'})['reason']=='broker_shutdown';assert not endpoint.exists()
        checks.append('graceful-broker-shutdown')
    finally:
        if broker.poll() is None: broker.terminate();broker.communicate(timeout=30)
        supervisor.terminate();out,err=supervisor.communicate(timeout=40);assert supervisor.returncode==0,(out,err)
    print(json.dumps({'passed':True,'nodeUid':10001,'brokerUid':0,'checks':checks,'gvisor':subprocess.check_output([str(runtime),'--version'],text=True).splitlines()[0]},sort_keys=True))


if __name__=='__main__':main()
