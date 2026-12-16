"""Exercise the two independent package formats using only a disposable key."""
from hashlib import sha256
from pathlib import Path
import os
import runpy
import struct
import subprocess
import tempfile
import unittest

stage = runpy.run_path(str(Path(__file__).resolve().parents[1] / "image/stage-fortiswire.py"))["stage"]


class RegistrationPackage(unittest.TestCase):
    def test_separate_signed_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            key, public = folder / "private", folder / "public"
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-out", key], check=True)
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public], check=True)
            elf = bytearray(120)
            elf[:7] = b"\x7fELF\x02\x01\x01"
            struct.pack_into("<H", elf, 18, 62)
            struct.pack_into("<Q", elf, 32, 64)
            struct.pack_into("<HH", elf, 54, 56, 1)
            struct.pack_into("<I", elf, 64, 1)
            for registration, names in [
                (False, ["fortiswired", "fortis-link", "OpenSSL-LICENSE.txt"]),
                (True, ["fortis-register", "fortis-proof"]),
            ]:
                manifest = folder / "SHA256SUMS"
                signature = folder / "SHA256SUMS.sig"
                lines = []
                for name in names:
                    binary = os.getenv("TEST_REGISTRATION_BINARIES") if registration else None
                    data = (Path(binary) / name).read_bytes() if binary else elf
                    (folder / name).write_bytes(data)
                    lines.append(f"{sha256(data).hexdigest()}  {name}\n")
                manifest.write_text("".join(lines))
                pin = sha256(manifest.read_bytes()).hexdigest()
                subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, "-out", signature, manifest], check=True)
                dest = folder / str(registration)
                stage(folder, dest, pin, public, registration)
                for name in names if registration else ["fortiswired"]:
                    self.assertEqual((dest / name).stat().st_mode & 0o777, 0o755)
                rejected = folder / "rejected"
                with self.assertRaises(ValueError):
                    stage(folder, rejected, pin, public, not registration)
                with self.assertRaises(ValueError):
                    stage(folder, rejected, "0"*64, public, registration)
                (folder / names[-1]).write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    stage(folder, rejected, pin, public, registration)
                self.assertFalse(rejected.exists())


if __name__ == "__main__":
    unittest.main()
