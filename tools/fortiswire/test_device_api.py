import http.client
import io
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import threading
import sys
import tempfile
import unittest
from unittest.mock import patch
from wsgiref.simple_server import make_server

from test_support import device_api
from test_support.enrollment import decoded, encoded, openssl


class ApiTests(unittest.TestCase):
    def post(self, raw, **overrides):
        result = []
        env = {"wsgi.url_scheme": "https", "REQUEST_METHOD": "POST", "PATH_INFO": "/api/enroll",
               "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(raw)),
               "wsgi.input": io.BytesIO(raw), **overrides}
        response = device_api.application(env, lambda code, headers: result.append((code, dict(headers))))
        code, headers = result[0]
        self.assertEqual(headers["Cache-Control"], "no-store")
        return code, b"".join(response)

    def https_post(self, raw):
        # Disposable CA and loopback only. Require trust and the correct server SAN.
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.minimum_version = ssl.TLSVersion.TLSv1_3
        server_tls.load_cert_chain("server.pem", "server.key")
        client_tls = ssl.create_default_context(cafile="ca.pem")
        client_tls.minimum_version = ssl.TLSVersion.TLSv1_3
        with make_server("127.0.0.1", 0, device_api.application) as server:
            server.base_environ["HTTPS"] = "on"
            server.socket = server_tls.wrap_socket(server.socket, server_side=True)
            server.timeout = 5
            worker = threading.Thread(target=server.handle_request, daemon=True)
            worker.start()
            with socket.create_connection(server.server_address, timeout=10) as sock:
                with client_tls.wrap_socket(sock, server_hostname="server.test") as tls:
                    self.assertEqual(tls.version(), "TLSv1.3")
                    tls.sendall(b"POST /api/enroll HTTP/1.0\r\nHost: server.test\r\n"
                                b"Content-Type: application/json\r\nContent-Length: " +
                                str(len(raw)).encode() + b"\r\n\r\n" + raw)
                    with http.client.HTTPResponse(tls) as response:
                        response.begin()
                        self.assertEqual(response.getheader("Cache-Control"), "no-store")
                        result = response.status, response.read()
            worker.join(5)
            self.assertFalse(worker.is_alive())
            return result

    @patch.object(device_api, "exchange")
    def test_reject_before_ssh(self, ssh):
        for raw in (b'{"action":"revoke"}', b'[]', b'{"device":"bad"}', b'{"device":"a","device":"b"}', b'x'*2049, b'['*1024 + b']'*1024):
            self.assertEqual(self.post(raw), ("403 Forbidden", b"{}"))
        raw = json.dumps(dict(slot=1, challenge=encoded(bytes(32)), device=encoded(bytes(91)),
                              proof=encoded(bytes(72)))).encode()
        for change in ({"wsgi.url_scheme": "http"}, {"REQUEST_METHOD": "GET"}, {"QUERY_STRING": "q=x"},
                       {"PATH_INFO": "/v1/device"}, {"PATH_INFO": "/admin"}, {"CONTENT_LENGTH": "100"}, {"HTTP_TRANSFER_ENCODING": "chunked"}):
            self.assertEqual(self.post(raw, **change), ("403 Forbidden", b"{}"))
        ssh.assert_not_called()
        ssh.side_effect = subprocess.TimeoutExpired("issuer", 50)
        self.assertEqual(self.post(raw), ("403 Forbidden", b"{}"))
        ssh.assert_called_once()

    def test_cli_and_adapter(self):
        tools = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            previous = os.getcwd()
            try:
                os.chdir(tmp)
                subprocess.run(["sh", tools.parents[2] / "fortiswire/vpn/tests/credentials.sh"],
                               check=True, stderr=subprocess.DEVNULL)
                Path("accounts.json").write_text(json.dumps(dict(
                    gateway="127.0.0.1", slots={"1": "team"}, enrollmentHost="vpn.fortisnet.io")))
                # Isolate both SSH hops. The real forced-command parser still runs.
                Path("ssh").write_text('#!/bin/sh\nread -r header\ncat >/dev/null\nprintf "ok %s\\n" "$header"\n')
                Path("admin.ip").write_text("127.0.0.1")
                Path("ssh").chmod(0o700)
                def invoke(account, raw):
                    return subprocess.run([sys.executable, "-I", tools / "test_support/enrollment.py", tmp, account],
                                          input=raw, capture_output=True, check=True,
                                          env=dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])).stdout

                invite = json.loads(invoke("team", b'{"action":"app-invite","slot":1}'))
                device = openssl("pkey", "-in", "client.key", "-pubout", "-outform", "DER")
                transcript = b"FortisWire enrollment v1\n" + decoded(invite["challenge"], 32) + device
                sig = openssl("dgst", "-sha256", "-sign", "client.key", data=transcript)
                raw = json.dumps(dict(slot=1, challenge=invite["challenge"],
                                      device=encoded(device), proof=encoded(sig))).encode()
                with patch.object(device_api, "exchange", lambda body: invoke("--device", body)):
                    code, profile = self.https_post(raw)
                    self.assertEqual(code, 200)
                    self.assertEqual(self.post(raw), ("200 OK", profile))
                    self.assertEqual(set(json.loads(profile)), {"signature", "body"})
                    status = json.loads(invoke("team", b'{"action":"status","slot":1}'))
                    invoke("team", json.dumps(dict(action="revoke", slot=1,
                                                   fingerprint=status["fingerprint"])).encode())
                    self.assertEqual(self.post(raw), ("403 Forbidden", b"{}"))
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
