#!/usr/bin/env python3
"""The pinned FortisWire gateway is fetched only when every check holds."""
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
fixture = runpy.run_path(str(ROOT / "tests/registration_package_test.py"))
REVISION = "0123456789abcdef0123456789abcdef01234567"


class GatewayPin(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder)
        self.image = self.folder / "image"
        self.image.mkdir()
        for name in ("fetch-fortiswire-gateway.sh", "stage-fortiswire.py"):
            shutil.copy(ROOT / "image" / name, self.image / name)
        self.key, public = fixture["keys"](self.folder)
        shutil.copy(public, self.image / "release-public.pem")
        self.store = self.folder / "store"
        revision = f"{REVISION}\n".encode()
        self.package = {
            "fortiswired": fixture["static_elf"](), "fortis-link": fixture["static_elf"](),
            "REVISION": revision, "FORTISAUTH_REVISION": revision,
            **{name: name.encode() for name in (
                "OpenSSL-LICENSE.txt", "libaegis-LICENSE.txt", "SQIsign-LICENSE.txt",
                "SQIsign-NOTICE.txt", "FortisAuth-LICENSE.txt")}}
        self.pin = fixture["seal"](self.store, self.package, self.key)

    def fetch(self, **changes):
        values = {"source": self.store.as_uri(), "revision": REVISION, "manifest_sha256": self.pin} | changes
        (self.image / "fortiswire-gateway.conf").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
        output = self.folder / "output"
        result = subprocess.run(["sh", self.image / "fetch-fortiswire-gateway.sh", output], check=False,
                                capture_output=True, text=True, env=os.environ | {"FORTIS_ALLOW_LOCAL_STORE": "1"})
        self.assertEqual(result.returncode == 0, output.exists(), result.stderr)
        return result

    def test_accepts_the_pinned_signed_package(self):
        result = self.fetch()
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.folder / "output"
        self.assertEqual({path.name for path in output.iterdir()},
                         self.package.keys() | {"SHA256SUMS", "SHA256SUMS.sig"})
        for name, data in self.package.items():
            self.assertEqual((output / name).read_bytes(), data)

    def test_refuses_another_manifest(self):
        self.assertIn("not the pinned one", self.fetch(manifest_sha256="0" * 64).stderr)

    def test_refuses_another_revision(self):
        self.assertIn("another FortisWire commit", self.fetch(revision="f" * 40).stderr)

    def test_refuses_a_changed_program(self):
        with (self.store / "fortiswired").open("ab") as program:
            program.write(b"x")
        self.assertIn("invalid FortisWire release", self.fetch().stderr)

    def test_refuses_a_signature_from_another_key(self):
        other = self.folder / "other"
        other.mkdir()
        key, _ = fixture["keys"](other)
        manifest = self.store / "SHA256SUMS"
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, "-out", self.store / "SHA256SUMS.sig", manifest],
                       check=True)
        self.assertEqual(hashlib.sha256(manifest.read_bytes()).hexdigest(), self.pin)
        result = self.fetch()
        self.assertIn("Verification failure", result.stdout + result.stderr)

    def test_refuses_unsafe_sources_and_pins(self):
        for change in ({"source": "http://example.test/gateway"}, {"revision": "main"}, {"manifest_sha256": "abc"},
                       {"revision": ""}):
            with self.subTest(change=change):
                self.assertEqual(self.fetch(**change).returncode, 2)


if __name__ == "__main__":
    unittest.main()
