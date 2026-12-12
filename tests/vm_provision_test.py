"""Exercise the provider inputs before placing anything in a guest root."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

PROVISION = Path(sys.argv.pop(1)).resolve()
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKliJm3tQ81hKO61FbZ5+jDU1C4esZKopEmn64v8N8L+"
SETTINGS = "#fortis-settings\nFORTIS_NATIVE_AUTO_UPDATE=0\n"


def http_response(data, code=200, headers=()):
    return (
        f"HTTP/1.0 {code} Response\r\n".encode()
        + b"".join(f"{key}: {value}\r\n".encode() for key, value in headers)
        + b"\r\n" + data
    )


class VMProvisionTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.out = self.root / "out"
        self.out.mkdir()

    def run_profile(self, provider, data, user=None):
        metadata = self.root / "metadata"
        metadata.write_bytes(data)
        userdata = self.root / "user-data"
        if user is not None:
            userdata.write_text(user)
        return subprocess.run([PROVISION, provider, metadata, userdata, self.out], capture_output=True)

    def test_nocloud_json(self):
        data = {"local-hostname": "fortis-vm.example", "public-keys": {"0": KEY + " test key"}}
        result = self.run_profile("nocloud", json.dumps(data).encode(), SETTINGS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / "hostname").read_text(), "fortis-vm\n")
        self.assertEqual((self.out / "authorized_keys").read_text(), KEY + "\n")
        self.assertEqual((self.out / "first-boot.conf").read_text(), SETTINGS.split("\n", 1)[1])

    def test_digitalocean_metadata_without_user_data(self):
        data = json.dumps({"hostname": "fortis-droplet", "public_keys": [KEY], "user_data": None}).encode()
        result = self.run_profile("digitalocean", http_response(data, headers=[("Content-Length", len(data))]))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / "hostname").read_text(), "fortis-droplet\n")
        self.assertEqual((self.out / "authorized_keys").read_text(), KEY + "\n")
        self.assertFalse((self.out / "first-boot.conf").exists())

    def test_invalid_metadata_never_writes_keys(self):
        data = json.dumps({"hostname": "fortis-droplet", "public_keys": [KEY]}).encode()
        for response in (
            http_response(data, 302),
            http_response(data, headers=[("Content-Length", len(data) + 1)]),
            http_response(data, headers=[("Transfer-Encoding", "chunked")]),
            http_response(b"x" * (65 * 1024)),
        ):
            with self.subTest(response=response[:100]):
                self.assertNotEqual(self.run_profile("digitalocean", response).returncode, 0)
                self.assertEqual(list(self.out.iterdir()), [])

    def test_rejects_key_options_and_newlines(self):
        for key in (f'command="echo test" {KEY}', KEY + "\n" + KEY, ""):
            with self.subTest(key=key):
                data = {"local-hostname": "fortis-vm", "public-keys": [key]}
                self.assertNotEqual(self.run_profile("nocloud", json.dumps(data).encode()).returncode, 0)
                self.assertEqual(list(self.out.iterdir()), [])

    def test_nocloud_user_data_never_runs_scripts(self):
        data = {"local-hostname": "fortis-vm", "public-keys": [KEY]}
        result = self.run_profile("nocloud", json.dumps(data).encode(), "#!/bin/sh\necho ignored\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.out / "first-boot.conf").exists())


if __name__ == "__main__":
    unittest.main()
