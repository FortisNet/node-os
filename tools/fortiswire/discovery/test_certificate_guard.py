"""Offline Linux lab with disposable credentials. Never touches the provisioned gateway."""
import hashlib
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest


class Guard(unittest.TestCase):
    def test_enrolled_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "guard"
            source = Path(__file__).with_name("certificate-guard.cpp").resolve()
            subprocess.run(["g++", "-std=c++23", "-Wall", "-Wextra", "-Werror",
                            "-DGUARD_FIXTURE", str(source), "-lcrypto", "-o", binary], check=True)

            def issue(*args):
                subprocess.run(["openssl", *args], cwd=root, capture_output=True, check=True)

            def attempt(request, expected, command="validate"):
                result = subprocess.run([binary], input=request, cwd=root, capture_output=True,
                                        env={"SSH_ORIGINAL_COMMAND": command})
                self.assertEqual(result.returncode, expected)

            issue("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                  "-nodes", "-keyout", "issuer", "-subj", "/CN=test", "-days", "2",
                  "-addext", "basicConstraints=critical,CA:TRUE", "-out", "ca.pem")
            ca = (root / "ca.pem").read_bytes()

            def leaf(role, key):
                if not (root / key).exists():
                    issue("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
                issue("req", "-new", "-key", key, "-subj", "/CN="+role+".test", "-out", "csr")
                (root / "extensions").write_text("extendedKeyUsage="+role+"Auth\nbasicConstraints=CA:FALSE\n")
                issue("x509", "-req", "-in", "csr", "-CA", "ca.pem", "-CAkey", "issuer",
                      "-days", "2", "-extfile", "extensions", "-out", "leaf")
                return (root / "leaf").read_bytes()

            server, client = leaf("server", "s"), leaf("client", "c")
            digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(client.decode())).hexdigest()
            (root / "slot-32").write_text(digest)
            (root / ("pin-"+digest+".pem")).write_bytes(client)
            (root / "server.pem").write_bytes(server)
            renewed = ca + leaf("server", "s") + leaf("client", "c")
            attempt(renewed, 0)
            for request in [b"", b"x"*16384, renewed+b"extra", ca+client+server,
                            ca+leaf("server", "unknown")+client, ca+server+server]:
                attempt(request, 1)
            for op in ["install", "drain", "resume", "validate; exit 0"]:
                attempt(renewed, 1, op)
            self.assertEqual((root / "server.pem").read_bytes(), server)


if __name__ == "__main__":
    unittest.main()
