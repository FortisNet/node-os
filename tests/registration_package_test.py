"""Exercise the gateway package formats using only a disposable key."""
from hashlib import sha256
from pathlib import Path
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


class GatewayPackage(unittest.TestCase):
    def test_gateway_alone(self):
        package = {name: static_elf() for name in ("fortiswired", "fortis-link", "OpenSSL-LICENSE.txt")}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            key, public = keys(folder)
            pin = seal(folder / "good", package, key)
            stage(folder / "good", folder / "staged", pin, public)
            self.assertEqual((folder / "staged/fortiswired").stat().st_mode & 0o777, 0o755)
            with self.assertRaises(ValueError):
                stage(folder / "good", folder / "rejected", "0" * 64, public)
            (folder / "good/fortiswired").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                stage(folder / "good", folder / "rejected", pin, public)
            self.assertFalse((folder / "rejected").exists())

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

            # The same package with the registration agent.
            complete = package | {"fortis-register": static_elf(), "NODE_REVISION": revision, "NODE_OS_REVISION": revision}
            pin = seal(folder / "complete", complete, key)
            stage(folder / "complete", folder / "with-agent", pin, public)
            for name in ("fortiswired", "fortis-register"):
                self.assertEqual((folder / "with-agent" / name).stat().st_mode & 0o777, 0o755)
            self.assertEqual((folder / "with-agent/NODE_REVISION").stat().st_mode & 0o111, 0)

            # Signed, but not one of the layouts.
            for index, wrong in enumerate([
                *({k: v for k, v in package.items() if k != name} for name in package),
                package | {"install.sh": b"unexpected"},
                package | {"fortis-register": static_elf()},
                *({k: v for k, v in complete.items() if k != name} for name in complete.keys() - package.keys()),
                complete | {"fortis-register": b"#!/bin/sh\n"},
                complete | {"fortis-proof": static_elf()},
                complete | {"NODE_REVISION": b"main\n"},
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
