"""Offline enrollment tests using actual issuer signatures and a simulated SSH transport."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest

from enrollment import Authority, TTL, encoded, openssl


class IssuerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.directory.name)
        fixture = Path(__file__).resolve().parents[3] / "node/vpn/tests/credentials.sh"
        subprocess.run(["sh", fixture], check=True, stderr=subprocess.DEVNULL)
        Path("accounts.json").write_text(json.dumps(dict(
            slots={"1": "one", "2": "two"}, gateway="127.0.0.1")))
        self.now = 12345
        self.messages = []
        self.db = sqlite3.connect("state")
        self.addCleanup(self.db.close)
        self.authority = Authority(self.db, self.send, lambda: self.now)

    def send(self, payload):
        self.messages.append(payload)
        return b"ok " + payload.splitlines(keepends=True)[0]

    def request(self, action, **body):
        return self.authority.handle("one", dict(action=action, slot=1, **body))

    def proof(self):
        invite = self.request("invite")
        point = openssl("pkey", "-in", "client.key", "-pubout", "-outform", "DER")
        transcript = b"FortisWire enrollment v1\n" + base64.b64decode(invite["challenge"]) + point
        signature = openssl("dgst", "-sha256", "-sign", "client.key", data=transcript)
        return dict(device=encoded(point), proof=encoded(signature))

    def test_account_and_limit(self):
        for args in (dict(action="invite", slot=2), dict(action="invite", slot=True),
                     dict(action="invite", slot=1, account="two"), dict(action="invite", slot=33)):
            with self.assertRaises(ValueError):
                self.authority.handle("one", args)
        self.request("invite")
        with self.assertRaises(ValueError):
            self.request("invite")
        with self.assertRaises(ValueError):
            self.authority.handle("two", dict(action="status", slot=1))
        self.assertEqual([], self.messages)

    def test_expired_challenge_cannot_be_replayed(self):
        proof = self.proof()
        self.now += TTL
        with self.assertRaises(ValueError):
            self.request("issue", **proof)
        self.request("invite")
        with self.assertRaises(subprocess.CalledProcessError):
            self.request("issue", **proof)
        self.assertEqual(self.request("status")["state"], "issuing")
        self.assertFalse(self.messages)

    def test_bad_signature_claims_challenge(self):
        proof = self.proof()
        with self.assertRaises(subprocess.CalledProcessError):
            self.request("issue", device=proof["device"], proof=encoded(b"wrong"))
        with self.assertRaises(ValueError):
            self.request("issue", **proof)
        self.assertFalse(self.messages)

    def test_recover_after_lost_grant_and_revocation_replies(self):
        proof = self.proof()
        self.authority.send = self.messages.append
        with self.assertRaises(ValueError):
            self.request("issue", **proof)
        self.assertEqual("grant", self.request("status")["state"])
        self.db.close()
        self.db = sqlite3.connect("state")
        self.addCleanup(self.db.close)
        self.authority = Authority(self.db, self.send, lambda: self.now)
        profile = self.request("retry")
        self.assertEqual(self.messages[0], self.messages[1])
        self.assertNotIn(b"PRIVATE KEY", self.messages[0])
        self.assertEqual(profile, self.request("retry"))
        body = base64.b64decode(profile["body"])
        Path("sig").write_bytes(base64.b64decode(profile["signature"]))
        Path("issuer").write_bytes(openssl("pkey", "-in", "ca.key", "-pubout"))
        openssl("dgst", "-sha256", "-verify", "issuer", "-signature", "sig",
                data=b"FortisWire iOS profile v1\n" + body)
        self.assertEqual(json.loads(body)["slot"], 1)
        old = self.request("status")["fingerprint"]
        self.authority.send = self.messages.append
        with self.assertRaises(ValueError):
            self.request("revoke", fingerprint=old)
        self.assertEqual(self.request("status")["state"], "revoke")
        self.authority.send = self.send
        self.assertEqual(self.request("retry"), dict(state="revoked"))
        self.assertEqual(self.messages[-1], self.messages[-2])
        self.request("issue", **self.proof())
        with self.assertRaises(ValueError):
            self.request("revoke", fingerprint=old)
        self.assertEqual("active", self.request("status")["state"])

    def test_sweep_only_retries_revocations(self):
        self.authority.send = self.messages.append
        with self.assertRaises(ValueError):
            self.request("issue", **self.proof())
        self.assertEqual([], self.authority.retry_revocations())
        self.assertEqual(len(self.messages), 1)
        with self.assertRaises(ValueError):
            self.request("revoke", fingerprint=self.request("status")["fingerprint"])
        self.assertEqual([1], self.authority.retry_revocations())
        self.authority.send = self.send
        self.assertEqual([], self.authority.retry_revocations())
        self.assertEqual("revoked", self.request("status")["state"])
        self.assertEqual(self.messages[1:], [self.messages[1]] * 3)

    def test_revocation_wins_while_grant_reply_is_in_flight(self):
        proof = self.proof()

        def delayed(payload):
            db = sqlite3.connect("state", timeout=0.1)
            try:
                other = Authority(db, self.send, lambda: self.now)
                result = other.handle("one", dict(action="revoke", slot=1,
                                                  fingerprint=other.device(1)["fingerprint"]))
                self.assertEqual(result, dict(state="revoked"))
            finally:
                db.close()
            return self.send(payload)

        self.authority.send = delayed
        with self.assertRaises(ValueError):
            self.request("issue", **proof)
        self.assertEqual("revoked", self.request("status")["state"])
        with self.assertRaises(ValueError):
            self.request("retry")

    def test_simultaneous_claim(self):
        proof = self.proof()

        def issue(_):
            db = sqlite3.connect("state")
            try:
                Authority(db, self.send, lambda: self.now).handle("one", dict(action="issue", slot=1, **proof))
                return True
            except ValueError:
                return False
            finally:
                db.close()

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(issue, range(2))), 1)
        self.assertEqual(len(self.messages), 1)


if __name__ == "__main__":
    unittest.main()
