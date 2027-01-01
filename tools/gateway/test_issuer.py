"""Use the actual issuer role and fleet triggers, with isolated cloud and SSH fixtures."""
import hashlib
import time
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

binary, account = map(Path.resolve, map(Path, sys.argv[1:]))
with TemporaryDirectory() as directory:
    root = Path(directory)
    env = {key: value for key, value in os.environ.items() if not key.startswith('PG')}
    env.update(PGHOST=directory, PGDATABASE='postgres', PATH=directory + ':' + env['PATH'])

    def run(*args, **kwargs):
        return subprocess.run(args, cwd=root, env=env, check=True, capture_output=True, text=True, **kwargs).stdout

    def sql(query):
        return run('psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-c', query).strip()

    run('initdb', '--no-locale', '-E', 'UTF8', '-A', 'trust', '-D', 'db')
    run('pg_ctl', '-D', 'db', '-l', 'postgres.log', '-o', f"-c listen_addresses='' -k {directory}", '-w', 'start')
    try:
        run('psql', '-Xq', '-v', 'ON_ERROR_STOP=1', '-f', account / 'schema.sql',
            '-f', account / 'deploy/fleet-issuer.sql')
        for key in ['fleet', 'certificate', 'receipt', 'capacity', 'host']:
            run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key)
        raw = run(binary, 'mint').split('=', 1)[1].strip()
        host = (root / 'host.pub').read_text().split()[1]
        ip = '192.0.2.71'
        digest = 'c' * 64
        msg = f'fortis-gateway-v1\n{ip}\n{host}\n{raw[65:]}'
        proof = hmac.new(raw[:64].encode(), msg.encode(), hashlib.sha256).hexdigest()
        (root / 'droplet').write_text('111 sg-a sgp1 222\n')
        response = dict(id=111, name='sg-a', region=dict(slug='sgp1'), image=dict(id=222),
                        networks=dict(v4=[dict(type='public', ip_address=ip)]), tags=['vpn'], status='active')
        (root / 'curl').write_text("#!/bin/sh\necho '" + json.dumps(dict(droplet=response)) + "'\n")
        (root / 'ssh').write_text(f"""#!/bin/sh
case "$*" in
*'vpn claim') echo '{host} {proof}';;
*'vpn accept') echo '{{"fingerprint":"{digest}"}}';;
*) exit 1;;
esac
""")
        for command in ('curl', 'ssh'):
            (root / command).chmod(0o700)
        sql("CREATE ROLE job LOGIN IN ROLE fortis_fleet_issuer")
        env['PGUSER'] = 'job'

        def insert(identity):
            sql(f"INSERT INTO vpn_fleet(gateway,pool,member,identity_hash,city,country) "
                f"VALUES('{ip}','sg',1,'{identity}','Singapore','SG')")

        insert('d' * 64)
        assert subprocess.run([binary, 'reconcile'], cwd=root, env=env, capture_output=True).returncode != 0
        assert sql('SELECT state FROM vpn_fleet') == 'pending'
        ssh = run('/usr/bin/ssh', '-G', '-F', str(root / 'ssh.conf'), 'sg-a')
        assert 'hostname ' + ip + '\n' in ssh
        assert 'stricthostkeychecking true\n' in ssh or 'stricthostkeychecking yes\n' in ssh
        assert 'userknownhostsfile ' + str(root.resolve()) + '/known_hosts\n' in ssh
        del env['PGUSER']
        sql('TRUNCATE vpn_fleet, vpn_fleet_history, vpn_gateway_management CASCADE')
        env['PGUSER'] = 'job'
        insert(digest)
        run(binary, 'reconcile')
        assert sql("SELECT state || revision FROM vpn_fleet") == 'approved2'
        assert not (root / 'ticket').exists()
        print('PASS PostgreSQL issuer permissions, mismatched identity, approval revision and ticket consumption')
        # Test production discovery as the restricted PostgreSQL role. The lab
        # fixture separately runs the real proof verifier on a recorded node.
        import base64
        public_key = run('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout')
        pub = subprocess.check_output(['openssl', 'pkey', '-pubout'], text=True, input=public_key)
        identity = json.dumps(dict(did='did:fortis:pq2:' + '1'*128,
                                   publicIdentity=base64.b64encode(bytes(12000)).decode()))
        message = dict(identity=identity, publicKey=pub, enabled=False, region='sgp1', country='SG',
                       fingerprint=hashlib.sha256((identity+pub).encode()).hexdigest())
        (root / 'node').write_text(json.dumps(message))
        (root / 'fortis-proof').write_text('#!/bin/sh\ntest "$1" = verify-reboot\n')
        (root / 'fortis-proof').chmod(0o700)
        response.update(tags=[], name='arbitrary', networks=dict(v4=[dict(type='public', ip_address='192.0.2.72')]))
        (root / 'curl').write_text(f"""#!/bin/sh
case "$*" in
 *per_page*) echo '{json.dumps(dict(droplets=[response],meta=dict(total=1)))}';;
 *health.json) printf '{{"healthy":true,"vpnEnrollment":"{host}","generatedMs":%s000}}' "$(date +%s)";;
 *droplets/111) echo '{json.dumps(dict(droplet=response))}';;
 *droplets/112) cat code;;
 *) exit 1;;
esac
""")
        (root / 'ssh').write_text("""#!/bin/sh
case "$*" in
 *StrictHostKeyChecking=yes*monitor) cat >monitor.received; echo "ok grant 32 $(cut -d' ' -f1 ../monitors/1)";;
 *StrictHostKeyChecking=yes*lifecycle) echo '{"managed":true,"enabled":true,"daysRemaining":25}';;
 *StrictHostKeyChecking=yes*) cat ../node;;
 *) exit 1;;
esac
""")
        (root / 'regions').mkdir()
        (root / 'monitors').mkdir()
        (root / 'monitors/1').write_text('f'*64 + ' 2200000000')
        (root / 'actions.template').write_text('{"monitor":["/opt/monitor","@IP@","@SLOT@"]}')
        (root / 'site.template').write_text('{"machines":[@MANAGED_MACHINES@]}')
        (root / 'rollout.template').write_text('{"hosts":{@MANAGED_ACTIONS@}}')
        for name, value in [('regions/sgp1','Singapore'),('image-id','222'),('policy','manual'),
                            ('inventory.template','{"hosts":[@MANAGED_HOSTS@]}')]:
            (root / name).write_text(value + '\n')

        def discover():
            result = subprocess.run([binary, 'discover'], cwd=root, env=env, capture_output=True, text=True)
            assert result.returncode == 0, result.stderr

        (root/'monitors/1').unlink()
        assert subprocess.run([binary, 'discover'], cwd=root, env=env, capture_output=True).returncode
        assert sql("SELECT prepared FROM vpn_gateway_management") == 'f'
        assert json.loads((root/'site.json').read_text())['machines'] == []
        (root/'clients').mkdir()
        run('openssl', 'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-x509', '-days', '3', '-subj', '/CN=Lab',
            '-addext', 'basicConstraints=CA:FALSE', '-addext', 'subjectAltName=DNS:client.test',
            '-addext', 'extendedKeyUsage=clientAuth', '-keyout', '/dev/null','-out','clients/1.pem')
        cert = (root/'clients/1.pem').read_bytes()
        der = subprocess.check_output(['openssl','x509','-outform','DER'],input=cert)
        (root/'monitors/1').write_text(hashlib.sha256(der).hexdigest()+' '+str(int(time.time())+86400))
        discover()
        state = "SELECT state || revision FROM vpn_fleet WHERE pool='do-111'"
        assert sql(state) == 'pending1'
        assert json.loads((root/'site.json').read_text())['machines'][0]['probe'] == 'probe-1'
        assert json.loads((root/'rollout.json').read_text())['hosts']['192.0.2.72']['monitor'][2] == '1'
        assert json.loads((root/'inventory.json').read_text())['hosts'][0]['id'] == 'do-111'
        (root / 'policy').write_text('auto')
        (root/'clients/1.pem').write_text('invalid')
        assert subprocess.run([binary, 'discover'], cwd=root, env=env, capture_output=True).returncode
        assert sql(state) == 'pending1' and sql('SELECT prepared FROM vpn_gateway_management') == 'f'
        (root/'clients/1.pem').write_bytes(cert)
        discover()
        assert sql(state) == 'approved2'
        run(binary,'install-monitor',root/'111')
        assert (root/'111/monitor.received').read_bytes() == cert
        (root / 'node').write_text(json.dumps(message | dict(enabled=True)))
        discover()
        assert sql(state) == 'approved2'
        assert sql("SELECT days_left FROM vpn_gateway_management") == '25'
        (root / '112').mkdir()
        (root / '112/bound').touch()
        (root / '112/original').write_text(json.dumps(message))
        (root / '112/known_hosts').write_text(f'{ip} ssh-ed25519 {host}')
        (root / '112/address').write_text('192.0.2.71')
        (root / '112/monitor').write_text('2')
        (root / '112/machine.json').write_text('{}')
        (root / 'assigned/2').write_text('112')
        del env['PGUSER']
        sql("INSERT INTO vpn_gateway_management VALUES('192.0.2.71',112,222,'sgp1','manual',35,now()-interval '2 hours')")
        sql("UPDATE vpn_fleet SET state='active' WHERE pool='sg'")
        env['PGUSER'] = 'job'
        def verify(expected):
            discover()
            assert sql("SELECT state FROM vpn_fleet WHERE pool='sg'")==expected
        (root/'code').write_text('404')
        verify('active')
        (root/'112/missing').write_text('1')
        for status in ('403','429','500','200'):
            (root/'code').write_text(status)
            verify('active')
        (root/'code').write_text('404')
        del env['PGUSER']
        sql("INSERT INTO vpn_app_receipts VALUES('192.0.2.71',1,now(),55,'{}',true)")
        env['PGUSER']='job'
        verify('active')
        del env['PGUSER']
        sql("UPDATE vpn_app_receipts SET received=now()-interval '2 hours'")
        env['PGUSER']='job'
        (root/'provider-anchor').write_text('999')
        verify('active')
        (root/'provider-anchor').unlink()
        verify('draining')
        verify('retired')
        verify('retired')
        del env['PGUSER']
        assert sql("SELECT string_agg(state,',' order by revision) FROM vpn_fleet_history WHERE gateway='192.0.2.71'").endswith('active,draining,retired')
        print('PASS active deletion, fresh receipt, non-404 errors, drain, retirement, history and repeat')
        # Two hours later the provider assigns the same address to a new ID.
        # The private key and monitor are fresh. No old approval transfers.
        new_identity = identity.replace('1'*128, '2'*128)
        replacement_key = run('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout')
        pub = subprocess.check_output(['openssl', 'pkey', '-pubout'], text=True, input=replacement_key)
        fresh = hashlib.sha256((new_identity+pub).encode()).hexdigest()
        (root/'node').write_text(json.dumps(message | dict(identity=new_identity,fingerprint=fresh,publicKey=pub)))
        response.update(id=113, networks=dict(v4=[dict(type='public', ip_address=ip)]))
        run('ssh-keygen','-q','-t','ed25519','-N','','-f','replacement')
        replacement = (root/'replacement.pub').read_text().split()[1]
        (root/'curl').write_text(f"""#!/bin/sh
case "$*" in
 *per_page*) echo '{json.dumps(dict(droplets=[response],meta=dict(total=1)))}';;
 *health.json) printf '{{"healthy":true,"vpnEnrollment":"{replacement}","generatedMs":%s000}}' "$(date +%s)";;
 *droplets/113) echo '{json.dumps(dict(droplet=response))}';;
 *droplets/112) echo 404;;
 *) exit 1;;
esac
""")
        env['PGUSER']='job'
        assert subprocess.run([binary,'discover'],cwd=root,env=env,capture_output=True).returncode
        del env['PGUSER']
        assert sql("SELECT count(*) FROM vpn_gateway_archive")=='0'
        sql("INSERT INTO vpn_fleet_withdrawals(gateway,revision) SELECT gateway,revision FROM vpn_fleet WHERE state='retired'")
        env['PGUSER']='job'
        for candidate, key in [(112,fresh),(113,digest)]:
            assert subprocess.run(['psql','-XAtq','-v','ON_ERROR_STOP=1','-c',
              f"SELECT fleet_prepare_address('{ip}',{candidate},'{key}')"],cwd=root,env=env,capture_output=True).returncode
        # With no spare monitor, adoption stalls safely at pending.
        assert subprocess.run([binary,'discover'],cwd=root,env=env,capture_output=True).returncode
        assert sql("SELECT state||revision FROM vpn_fleet WHERE pool='do-113'")=='pending6'
        run('openssl','req','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
            '-nodes','-x509','-days','3','-subj','/CN=Replacement',
            '-addext','basicConstraints=CA:FALSE','-addext','subjectAltName=DNS:client.test',
            '-addext','extendedKeyUsage=clientAuth','-keyout','/dev/null','-out','clients/3.pem')
        der = subprocess.check_output(['openssl','x509','-outform','DER'],input=(root/'clients/3.pem').read_bytes())
        (root/'monitors/3').write_text(hashlib.sha256(der).hexdigest()+' '+str(int(time.time())+86400))
        discover()
        discover()
        assert sql("SELECT state||revision FROM vpn_fleet WHERE pool='do-113'")=='approved7'
        assert replacement in (root/'113/known_hosts').read_text()
        del env['PGUSER']
        assert sql("SELECT droplet FROM vpn_gateway_archive")=='112'
        assert sql(f"SELECT count(*) FROM vpn_fleet_history WHERE gateway='{ip}'")=='7'
        print('PASS recycled IP, new identity, withdrawal barrier, independent monitor and continuous revision')
    finally:
        env.pop('PGUSER', None)
        run('pg_ctl', '-D', 'db', '-m', 'immediate', '-w', 'stop')
