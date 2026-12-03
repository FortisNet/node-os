#!/usr/bin/env python3
"""Test the snapshot downloader against a loopback HTTPS server."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

from tls_ca import create_certificates

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.stage_apk_snapshot import stage_snapshot


class SnapshotStageTest(unittest.TestCase):
    def test_staging(self):
        index = b"fixture index\n"
        package = b"fixture package\n"
        index_sha = hashlib.sha256(index).hexdigest()
        path = "/node-os/snapshots/2026-12-03.1/"
        requests = []
        redirect = False
        incomplete = False

        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                requests.append(self.path)
                if self.path == f"{path}x86_64/Packages.adb":
                    content = index
                elif self.path == f"{path}x86_64/fixture-1-r0.apk":
                    if redirect:
                        self.send_response(302)
                        self.send_header("Location", f"{path}redirected.apk")
                        self.end_headers()
                        return
                    content = package
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(content) + int(incomplete and content == package)))
                self.end_headers()
                self.wfile.write(content)

        with TemporaryDirectory() as work:
            root = Path(work)
            ca, cert, key, wrong_ca = create_certificates(root, "IP:127.0.0.1")
            lock = root / "packages.tsv"
            lock.write_text("fixture\t1-r0\n")
            with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.load_cert_chain(cert, key)
                server.socket = context.wrap_socket(server.socket, server_side=True)
                worker = Thread(target=server.serve_forever, daemon=True)
                worker.start()
                url = f"https://127.0.0.1:{server.server_port}{path}"
                try:
                    with patch.dict("os.environ", {"SSL_CERT_FILE": str(wrong_ca)}):
                        with self.assertRaisesRegex(OSError, "CERTIFICATE_VERIFY_FAILED"):
                            stage_snapshot(url, "x86_64", lock, index_sha, root / "wrong-ca")
                        self.assertEqual(requests, [])

                    with patch.dict("os.environ", {"SSL_CERT_FILE": str(ca), "https_proxy": "http://127.0.0.1:1"}):
                        failed = root / "failed"
                        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                            stage_snapshot(url, "x86_64", lock, "0" * 64, failed)
                        self.assertEqual(requests, [f"{path}x86_64/Packages.adb"])
                        self.assertFalse(failed.exists())

                        redirect = True
                        with self.assertRaisesRegex(ValueError, "redirected"):
                            stage_snapshot(url, "x86_64", lock, index_sha, failed)
                        self.assertEqual(requests[-2:], [f"{path}x86_64/Packages.adb", f"{path}x86_64/fixture-1-r0.apk"])
                        self.assertNotIn(f"{path}redirected.apk", requests)
                        self.assertFalse(failed.exists())

                        redirect = False
                        incomplete = True
                        with self.assertRaisesRegex(ValueError, "incomplete HTTPS download"):
                            stage_snapshot(url, "x86_64", lock, index_sha, failed)
                        self.assertFalse(failed.exists())

                        incomplete = False
                        output = root / "staged"
                        stage_snapshot(url, "x86_64", lock, index_sha, output)
                        self.assertEqual((output / "x86_64/Packages.adb").read_bytes(), index)
                        self.assertEqual((output / "x86_64/fixture-1-r0.apk").read_bytes(), package)
                        with self.assertRaises(FileExistsError):
                            stage_snapshot(url, "x86_64", lock, index_sha, output)
                        self.assertEqual(list(root.glob(".apk-snapshot-*")), [])

                        before = len(requests)
                        lock.write_text("fixture\t1-r0\nfixture\t2-r0\n")
                        with self.assertRaisesRegex(ValueError, "unique package name"):
                            stage_snapshot(url, "x86_64", lock, index_sha, failed)
                        with self.assertRaisesRegex(ValueError, "snapshot URL"):
                            stage_snapshot(url.replace("2026-12-03.1", "latest"), "x86_64", lock, index_sha, failed)
                        self.assertEqual(len(requests), before)
                finally:
                    server.shutdown()
                    worker.join()


if __name__ == "__main__":
    unittest.main()
