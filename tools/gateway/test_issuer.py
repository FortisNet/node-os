"""Use the actual issuer role and fleet triggers, with isolated cloud and SSH fixtures."""
import hashlib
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
        sql('TRUNCATE vpn_fleet, vpn_fleet_history')
        env['PGUSER'] = 'job'
        insert(digest)
        run(binary, 'reconcile')
        assert sql("SELECT state || revision FROM vpn_fleet") == 'approved2'
        assert not (root / 'ticket').exists()
        print('PASS PostgreSQL issuer permissions, mismatched identity, approval revision and ticket consumption')
    finally:
        env.pop('PGUSER', None)
        run('pg_ctl', '-D', 'db', '-m', 'immediate', '-w', 'stop')
