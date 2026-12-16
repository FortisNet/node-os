"""Exercise the offline CI-image trust checks without access to a release key."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import stage_ci_images as ci


class ImageVerification(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.manifest = self.directory / 'manifest.json'
        self.archive = self.directory / 'fortis-node-os-ci-arm64.tar.zst'
        self.archive.write_bytes(b'archive')
        self.entry = dict(archive=self.archive.name, bytes=7, sha256=ci.digest(self.archive),
                          id='sha256:' + 'a'*64, tag='fortis-node-os-ci-arm64:' + 'a'*64)
        self.data = dict(schema=1, purpose='node-os-ci', images={'arm64': self.entry},
                         inputs={p: ci.digest(ROOT / p)
                                 for p in ['tools/Dockerfile.ci', 'image/libaegis/check.c']})
        self.write_manifest()

    def write_manifest(self):
        self.manifest.write_text(json.dumps(self.data))
        self.pin = hashlib.sha256(self.manifest.read_bytes()).hexdigest()

    def reject(self, *, pin=None, arch='arm64', signature_failure=False):
        with mock.patch.object(subprocess, 'Popen') as load, mock.patch.object(
                subprocess, 'run') as signature:
            if signature_failure:
                signature.side_effect = subprocess.CalledProcessError(1, 'openssl')
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                ci.verify(self.directory, arch, pin or self.pin)
            load.assert_not_called()
            if signature_failure:
                self.assertIn('-verify', signature.call_args.args[0])

    def test_unpinned_manifest(self):
        self.reject(pin='0'*64)

    def test_invalid_signature(self):
        self.reject(signature_failure=True)

    def test_wrong_architecture(self):
        self.reject(arch='../arm64')

    def test_modified_archive_same_length(self):
        self.archive.write_bytes(b'archivX')
        self.reject()

    def test_wrong_purpose(self):
        self.data['purpose'] = 'runtime'
        self.write_manifest()
        self.reject()

    def test_recipe_drift(self):
        self.data['inputs']['tools/Dockerfile.ci'] = '0'*64
        self.write_manifest()
        self.reject()

    def test_retagged_image(self):
        self.entry['tag'] = 'other:latest'
        self.write_manifest()
        self.reject()


if __name__ == '__main__':
    unittest.main()
