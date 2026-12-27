"""Exercise the two independent package formats using only a disposable key."""
from hashlib import sha256
from pathlib import Path
import os
import runpy
import struct
import subprocess
import tempfile
import unittest

script = runpy.run_path(str(Path(__file__).resolve().parents[1] / "image/stage-fortiswire.py"))
stage = script["stage"]


def static_elf():
    elf = bytearray(120)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", elf, 18, 62)
    struct.pack_into("<Q", elf, 32, 64)
    struct.pack_into("<HH", elf, 54, 56, 1)
    struct.pack_into("<I", elf, 64, 1)
    return bytes(elf)


def keys(folder):
    key, public = folder / "private", folder / "public"
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-out", key], check=True)
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public], check=True)
    return key, public


def seal(package, files, key):
    """Write and sign a package. Returns the manifest pin."""
    package.mkdir()
    for name, data in files.items():
        (package / name).write_bytes(data)
    manifest = package / "SHA256SUMS"
    manifest.write_text("".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in files.items()))
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, "-out", package / "SHA256SUMS.sig", manifest], check=True)
    return sha256(manifest.read_bytes()).hexdigest()


class RegistrationPackage(unittest.TestCase):
    def test_separate_signed_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            key, public = keys(folder)
            elf = static_elf()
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

    def test_gateway_with_fortisauth(self):
        # The file set of FortisWire's "Static Linux gateway" workflow.
        notices = ["OpenSSL-LICENSE.txt", "libaegis-LICENSE.txt", "SQIsign-LICENSE.txt",
                   "SQIsign-NOTICE.txt", "FortisAuth-LICENSE.txt"]
        revision = b"0123456789abcdef0123456789abcdef01234567\n"
        package = {"fortiswired": static_elf(), "fortis-link": static_elf(),
                   "REVISION": revision, "FORTISAUTH_REVISION": revision,
                   **{name: name.encode() for name in notices}}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            key, public = keys(folder)
            pin = seal(folder / "good", package, key)
            stage(folder / "good", folder / "staged", pin, public)
            self.assertEqual({path.name for path in (folder / "staged").iterdir()},
                             (package.keys() - {"fortis-link"}) | {"SHA256SUMS", "SHA256SUMS.sig"})
            for name in package.keys() - {"fortis-link"}:
                self.assertEqual((folder / "staged" / name).read_bytes(), package[name])
                mode = (folder / "staged" / name).stat().st_mode
                self.assertEqual(bool(mode & 0o111), name == "fortiswired")

            # Signed, but not one of the two layouts.
            for index, wrong in enumerate([
                *({k: v for k, v in package.items() if k != name} for name in package),
                package | {"install.sh": b"unexpected"},
                package | {"fortis-register": static_elf()},
                package | {"REVISION": b"main\n"},
                package | {"FORTISAUTH_REVISION": revision * 2},
            ]):
                with self.subTest(index=index):
                    source = folder / f"wrong{index}"
                    pin = seal(source, wrong, key)
                    with self.assertRaises(ValueError):
                        stage(source, folder / "rejected", pin, public)
                    self.assertFalse((folder / "rejected").exists())


if __name__ == "__main__":
    unittest.main()
