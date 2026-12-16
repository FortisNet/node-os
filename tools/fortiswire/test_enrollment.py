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

from test_support.enrollment import Authority, TTL, encoded, openssl


class IssuerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.directory.name)
        fixture = Path(__file__).resolve().parents[3] / "fortiswire/vpn/tests/credentials.sh"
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

    def app_request(self, challenge=None, key="client.key"):
        if challenge is None:
            policy = json.loads(Path("accounts.json").read_text())
            policy["enrollmentHost"] = "vpn.fortisnet.io"
            Path("accounts.json").write_text(json.dumps(policy))
            challenge = self.request("app-invite")["challenge"]
        point = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
        transcript = b"FortisWire enrollment v1\n" + base64.b64decode(challenge) + point
        signature = openssl("dgst", "-sha256", "-sign", key, data=transcript)
        return dict(slot=1, challenge=challenge, device=encoded(point), proof=encoded(signature))

    def test_pool_requires_all_grants_and_revokes_original_peers(self):
        peer = "138.68.172.190"
        Path("backups").mkdir()
        Path("failover.json").write_text(json.dumps(dict(
            primary="127.0.0.1", location="London, UK", backups=[peer])))
        Path("ext").write_text("basicConstraints=CA:FALSE\nsubjectAltName=DNS:server.test\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", "outsider.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-extfile", "ext", "-out", f"backups/{peer}.pem")
        sent = []
        def send(message, address=None):
            sent.append((address, message.split()[0]))
            if len(sent) == 2:
                raise OSError()
            return self.send(message)
        self.authority.send = send
        req = self.app_request()
        with self.assertRaises(ValueError):
            self.authority.exchange(req)
        self.assertEqual(self.authority.device(1)["state"], "grant")
        result = self.authority.exchange(req)
        body = json.loads(base64.b64decode(result["body"]))
        self.assertEqual(list(body["backups"]), [peer])
        self.assertEqual(body["location"], "London, UK")
        Path("failover.json").unlink()
        self.request("revoke", fingerprint=self.authority.device(1)["fingerprint"])
        self.assertEqual(sent[-2:], [(None, b"revoke"), (peer, b"revoke")])

    def test_single_gateway_renewal_ignores_new_pool(self):
        envelope = self.authority.exchange(self.app_request())
        body = json.loads(base64.b64decode(envelope["body"]))
        self.now = body["renewAfter"]
        Path("failover.json").write_text("{}")
        renewed = self.authority.exchange(self.app_request(body["nextChallenge"]))
        self.assertNotIn("backups", json.loads(base64.b64decode(renewed["body"])))

    def test_partial_retirement_still_revokes_current_generation(self):
        envelope = self.authority.exchange(self.app_request())
        body = json.loads(base64.b64decode(envelope["body"]))
        self.now = body["renewAfter"]
        old = self.request("status")["fingerprint"]

        def partial(message):
            if message == f"revoke 1 {old}\n".encode():
                raise OSError()
            return self.send(message)

        self.authority.send = partial
        with self.assertRaises(ValueError):
            self.authority.exchange(self.app_request(body["nextChallenge"]))
        new = self.request("status")["fingerprint"]
        with self.assertRaises(ValueError):
            self.request("revoke", fingerprint=new)
        self.assertIn(f"revoke 1 {new}\n".encode(), self.messages)
        self.assertEqual(self.request("status")["state"], "revoke")
        self.authority.send = self.send
        self.assertEqual(self.request("retry"), dict(state="revoked"))

    def test_passwordless_enrollment(self):
        exchange = self.authority.exchange
        key = openssl("pkey", "-in", "client.key", "-pubout", "-outform", "DER")
        hello = dict(device=encoded(key))
        with self.assertRaises(ValueError):
            exchange(hello)
        Path("automatic.key").write_bytes(os.urandom(32))
        policy = dict(slots={"1": "automatic", "2": "two"}, gateway="127.0.0.1",
                      automaticSlots=[1], enrollmentHost="vpn.fortisnet.io")
        Path("accounts.json").write_text(json.dumps(policy))
        ticket = exchange(hello)
        self.assertIsNone(self.authority.device(1))
        self.now += TTL
        with self.assertRaises(ValueError):
            exchange(self.app_request(ticket["challenge"]))
        ticket = exchange(hello)
        request = self.app_request(ticket["challenge"])
        for change in [dict(slot=2), dict(device=encoded(os.urandom(91))),
                       dict(challenge=encoded(os.urandom(32))), dict(proof="AA==")]:
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                exchange({**request, **change})
            self.assertIsNone(self.authority.device(1))
        self.assertFalse(self.messages)
        signed = exchange(request)
        self.assertEqual(exchange(hello), ticket)
        self.assertEqual(exchange(request), signed)
        other = openssl("pkey", "-in", "server.key", "-pubout", "-outform", "DER")
        with self.assertRaises(ValueError):
            exchange(dict(device=encoded(other)))
        self.assertEqual(len(self.messages), 1)
        self.authority.handle("automatic", dict(action="revoke", slot=1,
                              fingerprint=self.authority.device(1)["fingerprint"]))
        for replay in (hello, request):
            with self.assertRaises(ValueError):
                exchange(replay)

    def test_mobile_renew_and_recover(self):
        exchange = self.authority.exchange
        first = self.app_request()
        for change in (dict(slot=2), dict(challenge=encoded(os.urandom(32))), dict(action="revoke")):
            with self.assertRaises(ValueError):
                exchange({**first, **change})
        signed = exchange(first)
        self.assertEqual(exchange(first), signed)
        body = json.loads(base64.b64decode(signed["body"]))
        renewal = self.app_request(body["nextChallenge"])
        with self.assertRaises(ValueError):
            exchange(renewal)
        self.now = body["renewAfter"]
        for bad in (self.app_request(body["nextChallenge"], "server.key"),
                    dict(renewal, proof=first["proof"])):
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                exchange(bad)
        old = self.request("status")["fingerprint"]
        self.authority.send = self.messages.append
        with self.assertRaises(ValueError):
            exchange(renewal)
        self.assertEqual(self.messages[-1], f"revoke 1 {old}\n".encode())
        self.authority.send = self.send
        rotated = exchange(renewal)
        self.assertNotEqual(rotated, signed)
        self.assertEqual(rotated, exchange(renewal))
        self.assertNotEqual(self.request("status")["fingerprint"], old)
        with self.assertRaises(ValueError):
            exchange(first)
        self.request("revoke", fingerprint=self.request("status")["fingerprint"])
        with self.assertRaises(ValueError):
            exchange(renewal)

    def test_operator_approved_same_key_recovery(self):
        Path("automatic.key").write_bytes(os.urandom(32))
        policy = dict(slots={"1":"automatic"}, gateway="127.0.0.1",
                      automaticSlots=[1], enrollmentHost="vpn.fortisnet.io")
        Path("accounts.json").write_text(json.dumps(policy))
        exchange = self.authority.exchange
        device = openssl("pkey", "-in", "client.key", "-pubout", "-outform", "DER")
        ticket = exchange(dict(device=encoded(device)))
        first = exchange(self.app_request(ticket["challenge"]))
        old = json.loads(base64.b64decode(first["body"]))
        renewal = self.app_request(old["nextChallenge"])
        self.now += 86401
        with self.assertRaises(ValueError):
            exchange(renewal)
        policy["recoveryFingerprints"] = {"1":self.authority.device(1)["fingerprint"]}
        Path("accounts.json").write_text(json.dumps(policy))
        with self.assertRaises((ValueError,subprocess.CalledProcessError)):
            exchange(dict(renewal,proof="AA=="))
        second = exchange(renewal)
        self.assertEqual(second,exchange(renewal))
        new = json.loads(base64.b64decode(second["body"]))
        self.assertNotEqual(old["client"],new["client"])
        self.assertEqual(old["slot"],new["slot"])
        self.now += 86401
        with self.assertRaises(ValueError):
            exchange(self.app_request(new["nextChallenge"]))

    def test_expired_or_reassigned_mobile_cannot_rotate(self):
        signed = self.authority.exchange(self.app_request())
        body = json.loads(base64.b64decode(signed["body"]))
        renewal = self.app_request(body["nextChallenge"])
        self.now += 86400
        with self.assertRaises(ValueError):
            self.authority.exchange(renewal)
        self.now = body["renewAfter"]
        policy = json.loads(Path("accounts.json").read_text())
        policy["slots"]["1"] = "different"
        Path("accounts.json").write_text(json.dumps(policy))
        with self.assertRaises(ValueError):
            self.authority.exchange(renewal)
        self.assertEqual(len(self.messages), 1)

    def test_revocation_interrupts_rotation(self):
        exchange = self.authority.exchange
        signed = exchange(self.app_request())
        body = json.loads(base64.b64decode(signed["body"]))
        self.now = body["renewAfter"]
        renewal = self.app_request(body["nextChallenge"])
        old = self.request("status")["fingerprint"]

        def interrupt(message):
            self.authority.send = self.send
            self.request("revoke", fingerprint=self.request("status")["fingerprint"])
            return self.send(message)

        self.authority.send = interrupt
        with self.assertRaises(ValueError):
            exchange(renewal)
        self.assertEqual(self.request("status")["state"], "revoked")
        self.assertEqual(sum(m.startswith(b"grant ") for m in self.messages), 1)
        self.assertIn(f"revoke 1 {old}\n".encode(), self.messages)
        self.assertIn(f"revoke 1 {self.request('status')['fingerprint']}\n".encode(), self.messages)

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
