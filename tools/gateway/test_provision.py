"""End-to-end bootstrap fixture. Run in a throwaway offline Linux container only."""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
GUARD = Path('/usr/libexec/fortis/gateway-guard')
ETC = Path('/etc/fortis')
IP = '192.0.2.42'


def key(index):
    blob = bytes.fromhex('0000000b') + b'ssh-ed25519' + bytes.fromhex('00000020') + bytes([index]) * 32
    return 'ssh-ed25519 ' + base64.b64encode(blob).decode() + '\n'


def script(path, body):
    path.write_text('#!/bin/sh\nset -eu\n' + body)
    path.chmod(0o755)


class Provision(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (Path('/.dockerenv').exists() and os.getuid() == 0 and
                os.getenv('FORTIS_DISPOSABLE_GATEWAY') == '1' and not ETC.exists()):
            raise unittest.SkipTest('requires empty disposable container')
        GUARD.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / 'build/native-controller', GUARD)
        GUARD.chmod(0o755)
        Path('/etc/ssh').mkdir(exist_ok=True)
        Path('/etc/ssh/ssh_host_ed25519_key.pub').write_text(key(6))
        script(Path('/usr/sbin/fortis'), """
case "$*" in
  'vpn enable') echo enabled >>/enabled;;
  'vpn enrollment') printf '{"fingerprint":"%064d"}\\n' 1;;
  *) exit 2;;
esac
""")

    def test_ticketless_local_consent(self):
        (ETC / 'gateway-ticket').unlink()
        (ETC / 'gateway-request').write_text(IP + '\n')
        request = Path('/var/lib/fortis/fortiswire/regional-request')
        request.parent.mkdir(parents=True, exist_ok=True)
        command = [GUARD, 'fleet', 'fortis vpn accept']
        self.assertNotEqual(subprocess.run(command).returncode, 0)
        request.touch()
        self.addCleanup(request.unlink)
        before = Path('/enabled').read_bytes() if Path('/enabled').exists() else b''
        for _ in range(2):
            self.assertIn('fingerprint', json.loads(subprocess.check_output(command)))
        self.assertTrue((ETC / 'gateway-bound').exists())
        self.assertEqual(before, Path('/enabled').read_bytes() if Path('/enabled').exists() else b'')
        self.assertFalse((ETC / 'gateway-ticket').exists())

    def setUp(self):
        ETC.mkdir()
        self.addCleanup(shutil.rmtree, ETC)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.job = Path(tmp.name)
        for i, role in enumerate(('fleet', 'certificate', 'receipt', 'capacity')):
            (self.job / (role + '.pub')).write_text(key(i))
        (self.job / 'droplet').write_text('12345 sg-a sgp1 98765\n')
        self.host = dict(id=12345, name='sg-a', image=dict(id=98765), status='active',
                         region=dict(slug='sgp1'), tags=['vpn'], networks=dict(v4=[dict(type='public', ip_address=IP)]))
        (self.job / 'response').write_text(json.dumps(dict(droplet=self.host)))
        script(self.job / 'curl', 'cat response\n')
        script(self.job / 'ssh', """
case "$*" in
  *StrictHostKeyChecking=no*'fortis vpn claim') op=claim;;
  *StrictHostKeyChecking=yes*lifecycle) cat report; exit;;
  *StrictHostKeyChecking=yes*'fortis vpn accept') test -s known_hosts; op=accept;;
  *) exit 1;;
esac
exec /usr/libexec/fortis/gateway-guard fleet "fortis vpn $op"
""")
        script(self.job / 'psql', """
test -s identity
case "$*" in
  *192.0.2.42*UPDATE*vpn_fleet*) test -f approved && echo 2;;
  *) exit 1;;
esac
""")
        out = self.attempt('mint', 0)
        self.ticket = (self.job / 'ticket').read_text().strip()
        self.assertEqual(out, '#fortis-settings\nFORTIS_VPN_TICKET=' + self.ticket + '\n')
        (ETC / 'gateway-ticket').write_text(self.ticket + '\n' + IP + '\n')

    def attempt(self, operation='reconcile', expected=1):
        result = subprocess.run([ROOT / 'build/fortis-gateway-provision', operation], cwd=self.job,
                                env={'PATH': str(self.job) + ':/usr/bin:/bin'}, capture_output=True, text=True)
        self.assertEqual(result.returncode, expected, result.stderr)
        if operation != 'mint':
            self.assertNotIn(self.ticket[:64], result.stdout + result.stderr)
        return result.stdout

    def test_pending_then_approved(self):
        Path('/enabled').unlink(missing_ok=True)
        self.attempt('mint')
        self.attempt()
        self.assertEqual((self.job / 'known_hosts').read_text(), IP + ' ' + key(6))
        self.assertFalse((ETC / 'gateway-ticket').exists())
        self.assertFalse((self.job / 'complete').exists())
        config = (self.job / 'ssh.conf').read_text()
        self.assertIn('StrictHostKeyChecking yes', config)
        self.assertIn('HostName ' + IP, config)
        (self.job / 'approved').touch()
        self.attempt(expected=0)
        report = self.job / 'report'
        report.write_text('{"managed":true,"enabled":true,"daysRemaining":90,"state":"current"}\n')
        self.attempt(expected=0)
        report.write_text('{"managed":true,"enabled":true,"daysRemaining":5,"state":"renewal_due"}\n')
        self.attempt()
        report.write_text('{"managed":true,"enabled":false,"state":"offline"}\n')
        self.attempt()
        self.assertEqual(Path('/enabled').read_text(), 'enabled\n')
        self.assertFalse((self.job / 'ticket').exists())
        self.assertTrue((self.job / 'complete').exists())
        self.assertNotEqual(subprocess.run([GUARD, 'fleet', 'fortis vpn claim']).returncode, 0)

    def test_lifecycle(self):
        (ETC / 'gateway-bound').touch()
        def status(ok=True):
            result = subprocess.run([GUARD, 'certificate', 'lifecycle'], capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, ok)
            return json.loads(result.stdout)
        self.assertEqual(status()['state'], 'pending')
        (ETC / 'fortiswire.enabled').touch()
        self.assertEqual(status(False)['state'], 'invalid')
        base = Path('/var/lib/fortis/fortiswire')
        base.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, base)
        for days, expected in [(90, 'current'), (18, 'renewal_due')]:
            subprocess.run(['openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt',
                            'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'fixture.key',
                            '-subj', '/CN=fixture', '-days', str(days), '-out', 'ca.pem'],
                           cwd=base, check=True, capture_output=True)
            subprocess.run(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                            '-nodes', '-keyout', 'server.key', '-subj', '/CN=server.test', '-out', 'csr'],
                           cwd=base, check=True, capture_output=True)
            subprocess.run(['openssl', 'x509', '-req', '-in', 'csr', '-CA', 'ca.pem', '-CAkey', 'fixture.key',
                            '-days', '120', '-out', 'server.pem'], cwd=base, check=True, capture_output=True)
            self.assertEqual(status()['state'], expected)
            self.assertIn(status()['daysRemaining'], [days - 1, days])

    def test_wrong_provider_never_contacts_gateway(self):
        for change in [dict(id=9876), dict(name='another'), dict(tags=[]), dict(status='off'),
                       dict(region=dict(slug='other')), dict(image=dict(id=100)),
                       dict(networks=dict(v4=self.host['networks']['v4'] * 2))]:
            (self.job / 'response').write_text(json.dumps(dict(droplet=self.host | change)))
            self.attempt()
            self.assertFalse((self.job / 'address').exists())

    def test_substituted_address(self):
        (self.job / 'address').write_text('192.0.2.43\n')
        self.attempt()
        self.assertFalse((self.job / 'known_hosts').exists())

    def test_wrong_secret(self):
        (self.job / 'ticket').write_text('ab' * 32 + self.ticket[64:] + '\n')
        self.attempt()
        self.assertFalse((self.job / 'known_hosts').exists())

    def test_expired(self):
        fields = self.ticket.split(',')
        fields[1] = '1'
        (self.job / 'ticket').write_text(','.join(fields) + '\n')
        self.attempt()
        self.assertFalse((self.job / 'known_hosts').exists())

    def test_duplicate_key(self):
        (self.job / 'ticket').unlink()
        (self.job / 'fleet.pub').write_text(key(1))
        self.attempt('mint')

    def test_changed_identity(self):
        self.attempt()
        (self.job / 'approved').touch()
        (self.job / 'identity').write_text('a' * 64 + '\n')
        self.attempt()
        self.assertFalse((self.job / 'complete').exists())

    def test_monitor_slot_scope(self):
        command = [GUARD, 'fleet', 'fortis vpn monitor']
        for name in ['gateway-bound', 'gateway-request', 'fortiswire.enabled']:
            (ETC / name).touch()
        script(GUARD.parent / 'fortiswired', 'test "$1" = --manage; cat')
        client = subprocess.check_output([
            'openssl', 'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-x509', '-days', '1', '-subj', '/CN=Lab',
            '-addext', 'basicConstraints=CA:FALSE', '-addext', 'subjectAltName=DNS:client.test',
            '-addext', 'extendedKeyUsage=clientAuth', '-keyout', '/dev/null'], stderr=subprocess.DEVNULL)
        result = subprocess.check_output(command, input=client)
        self.assertRegex(result.splitlines()[0], rb'^grant 32 [0-9a-f]{64}$')
        self.assertTrue(result.endswith(client))
        for bad in [client + client, b'grant 1 x' + client, client + b'revoke', b'']:
            self.assertNotEqual(subprocess.run(command, input=bad, capture_output=True).returncode, 0)

    def test_no_shell_or_premature_management(self):
        for role, op in [('fleet', 'fortis vpn activate'), ('fleet', 'fortis vpn enrollment; true'),
                         ('capacity', 'status'), ('other', 'fortis vpn accept')]:
            self.assertNotEqual(subprocess.run([GUARD, role, op], capture_output=True).returncode, 0)


if __name__ == '__main__':
    unittest.main()
