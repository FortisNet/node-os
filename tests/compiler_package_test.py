"""Authentication must fail before an untrusted container is imported."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import compiler_package as package


class CompilerPackage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for profile in package.PROFILES:
            for arch in package.TARGETS:
                prefix = f'{profile}-{arch}'
                (self.root / f'{prefix}.tar.zst').write_text(prefix)
                (self.root / f'{prefix}.tsv').write_text('dpkg')
        package.prepare(self.root, 'a'*40, '12')
        self.path = self.root / 'manifest.json'
        self.pin = package.digest(self.path)

    def check(self):
        return package.validate(self.root, 'release', 'amd64', self.pin)

    def test_valid_tuple(self):
        with patch.object(subprocess, 'run') as signature:
            entry = self.check()
            self.assertEqual(entry['gcc'], '15.2.0')
            self.assertEqual(entry['target'], 'x86_64-linux-musl')
            self.assertIn('-verify', signature.call_args.args[0])

    def test_unsigned_manifest(self):
        with patch.object(subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'openssl')):
            with self.assertRaises(subprocess.CalledProcessError):
                self.check()

    def test_stale_pin(self):
        self.pin = 'f'*64
        with self.assertRaises(ValueError):
            self.check()

    def test_modified_bytes(self):
        for suffix in ['tar.zst', 'tsv']:
            path = self.root / f'release-amd64.{suffix}'
            original = path.read_bytes()
            path.write_bytes(b'x'*len(original))
            with patch.object(subprocess, 'run'), self.assertRaises(ValueError):
                self.check()
            path.write_bytes(original)

    def test_swapped_role_architecture_or_recipe(self):
        initial = self.path.read_bytes()
        for field in ['arch', 'target', 'profile', 'tag', 'inputs', 'gcc']:
            data = json.loads(initial)
            data['images']['release-amd64'][field] = 'other'
            self.path.write_text(json.dumps(data))
            self.pin = package.digest(self.path)
            with self.subTest(field=field), patch.object(subprocess, 'run'), self.assertRaises(ValueError):
                self.check()


if __name__ == '__main__':
    unittest.main()
