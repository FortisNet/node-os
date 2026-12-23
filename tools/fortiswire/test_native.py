"""Black-box C++ issuer tests. Use an isolated test build with mock_gateway.cpp."""
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest

binary = os.environ.get("FORTIS_TEST_ISSUER")


@unittest.skipUnless(binary, "requires the isolated native issuer test build")
class NativeIssuer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        subprocess.run(["sh", Path(__file__).resolve().parents[3] / "fortiswire/vpn/tests/credentials.sh"],
                       cwd=self.root, check=True, stderr=subprocess.DEVNULL)
        self.policy = dict(gateway="127.0.0.1", slots={"1":"automatic","2":"owner"},
                           enrollmentHost="vpn.fortisnet.io", automaticSlots=[1])
        self.configure()
        (self.root / "automatic.key").write_bytes(os.urandom(32))
        (self.root / "admin.ip").write_text("127.0.0.1")

    def configure(self):
        (self.root / "accounts.json").write_text(json.dumps(self.policy))

    def call(self, payload, role="--device", ok=True):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        p = subprocess.run([binary, self.root, role], input=data, capture_output=True, timeout=10)
        if ok:
            self.assertEqual(p.returncode, 0, p.stderr)
            return json.loads(p.stdout) if p.stdout else None
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(p.stdout, b"")

    def ssl(self, *args, raw=b""):
        return subprocess.check_output(["openssl", *args], input=raw, cwd=self.root)

    def request(self, invite=None, key="client.key"):
        device = self.ssl("pkey","-in",key,"-pubout","-outform","DER")
        encoded = base64.b64encode(device).decode()
        if not invite:
            invite = self.call(dict(device=encoded))
        challenge = invite["challenge"]
        proof = self.ssl("dgst","-sha256","-sign",key,
                         raw=b"FortisWire enrollment v1\n"+base64.b64decode(challenge)+device)
        return dict(slot=invite["slot"],challenge=challenge,device=encoded,
                    proof=base64.b64encode(proof).decode())

    def age(self, seconds):
        db = sqlite3.connect(self.root/"registry.sqlite3")
        try:
            with db:
                db.execute("UPDATE devices SET created=unixepoch()-?", (seconds,))
                return db.execute("SELECT fingerprint FROM devices").fetchone()[0]
        finally:
            db.close()

    def test_recovery(self):
        req = self.request()
        profile = self.call(req)
        self.assertEqual(self.call(req), profile)
        raw = base64.b64decode(profile["body"])
        (self.root/"sig").write_bytes(base64.b64decode(profile["signature"]))
        (self.root/"pub").write_bytes(self.ssl("x509","-in","ca.pem","-pubkey","-noout"))
        self.ssl("dgst","-sha256","-verify","pub","-signature","sig",raw=b"FortisWire iOS profile v1\n"+raw)
        challenge = dict(slot=1,challenge=json.loads(raw)["nextChallenge"])
        renew = self.request(challenge)
        self.call(renew,ok=False)
        old = self.age(86401)
        self.call(renew,ok=False)
        self.policy["recoveryFingerprints"]={"1":old}
        self.configure()
        self.call(self.request(challenge,"alternate.key"),ok=False)
        self.age(7*86400)
        self.call(renew,ok=False)
        self.age(86401)
        self.call(dict(renew,proof=req["proof"]),ok=False)
        fresh = self.call(renew)
        self.assertNotEqual(fresh,profile)
        self.call(req,ok=False)
        self.assertIn("revoke 1 "+old,(self.root/"gateway.log").read_text())

    def test_account_authorized_renewal(self):
        first = self.call(self.request())
        challenge = json.loads(base64.b64decode(first["body"]))["nextChallenge"]
        req = self.request(dict(slot=1, challenge=challenge))
        old = self.age(30 * 86400)
        self.ssl("genpkey", "-algorithm", "ed25519", "-out", "renew.key")
        pub = self.ssl("pkey", "-in", "renew.key", "-pubout", "-outform", "DER")
        self.policy["renewalPublicKey"] = base64.b64encode(pub[-32:]).decode()
        self.configure()

        def grant(request, seconds=45, fingerprint=old):
            expires = int(time.time()) + seconds
            message = "\n".join(["FortisWire account renewal v1", "1", fingerprint,
                                  request["device"], challenge, request["proof"], str(expires)])
            (self.root / "message").write_text(message)
            sig = self.ssl("pkeyutl", "-sign", "-rawin", "-inkey", "renew.key", "-in", "message")
            return dict(request, renewal=dict(expires=expires, signature=base64.b64encode(sig).decode()))

        self.call(req, ok=False)
        self.call(grant(req, -1), ok=False)
        self.call(grant(req, 180), ok=False)
        self.call(grant(req, fingerprint="0"*64), ok=False)
        self.call(grant(self.request(dict(slot=1, challenge=challenge), "alternate.key")), ok=False)
        self.call(grant(dict(req, proof=self.request()["proof"])), ok=False)
        valid = grant(req)
        fresh = self.call(valid)
        self.assertNotEqual(first, fresh)
        self.assertEqual(self.call(valid), fresh)
        self.assertEqual((self.root/"gateway.log").read_text().count("revoke 1 "+old), 1)

    def test_manual_and_revoke(self):
        invite = self.call(dict(action="app-invite",slot=2),"owner")
        req = self.request(invite)
        self.call(req)
        self.age(65000)
        status = self.call(dict(action="status",slot=2),"owner")
        revoke = dict(action="revoke",slot=2,fingerprint=status["fingerprint"])
        self.call(revoke,"other",False)
        (self.root/"offline").touch()
        self.call(revoke,"owner",False)
        self.call(req,ok=False)
        (self.root/"offline").unlink()
        self.call({}, "--retry-revocations")
        self.assertEqual(self.call(revoke,"owner"), dict(state="revoked"))

    def test_invalid_and_concurrent(self):
        self.call(b'{"device":"bad","device":"bad"}',ok=False)
        req=self.request()
        self.call(dict(req,slot=True),ok=False)
        self.call(dict(req,action="invite"),ok=False)
        self.call(dict(req,challenge=base64.b64encode(bytes(32)).decode()),ok=False)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results=list(pool.map(lambda _:subprocess.run([binary,self.root,"--device"],
                input=json.dumps(req).encode(),capture_output=True,timeout=10),range(2)))
        success=[json.loads(r.stdout) for r in results if r.returncode==0]
        self.assertTrue(success)
        self.assertTrue(all(r==success[0] for r in success))
        self.assertEqual(self.call(req),success[0])

    def test_failed_claim(self):
        req=self.request(self.call(dict(action="app-invite",slot=2),"owner"))
        self.call(dict(req,proof=base64.b64encode(bytes(64)).decode()),ok=False)
        self.call(req,ok=False)

    def test_pool_retirement(self):
        backup="138.68.172.190"
        (self.root/"backups").mkdir()
        (self.root/"backups"/(backup+".ip")).write_text("127.0.0.1")
        (self.root/"failover.json").write_text(json.dumps(dict(primary="127.0.0.1",
            backups=[backup],location="London, UK")))
        (self.root/"backups"/(backup+".pem")).write_bytes((self.root/"server.pem").read_bytes())
        self.call(self.request(),ok=False)

    def test_recycle_after_ack_only(self):
        self.policy["recycleRevoked"] = True
        self.configure()
        req = self.request()
        stale = self.request(key="alternate.key")
        self.call(req)
        old = self.call(dict(action="status", slot=1), "automatic")["fingerprint"]
        revoke = dict(action="revoke", slot=1, fingerprint=old)
        (self.root/"offline").touch()
        self.call(revoke, "automatic", False)
        self.call(dict(device=stale["device"]), ok=False)
        (self.root/"offline").unlink()
        self.call({}, "--retry-revocations")
        fresh = self.request(key="alternate.key")
        self.call(stale, ok=False)
        self.call(req, ok=False)
        self.call(dict(device=req["device"]), ok=False)
        self.call(fresh)
        self.call(revoke, "automatic", False)
        self.call(req, ok=False)
        self.assertEqual(self.call(dict(action="status", slot=1), "automatic")["state"], "active")

    def test_reserved_monitor(self):
        self.policy["monitorSlot"] = 1
        self.configure()
        self.call(dict(device=base64.b64encode(
            self.ssl("pkey","-in","client.key","-pubout","-outform","DER")).decode()), ok=False)

    def test_recycle_job_requires_matching_ack_and_opt_in(self):
        self.call(self.request())
        old = self.call(dict(action="status", slot=1), "automatic")["fingerprint"]
        self.call(dict(action="revoke", slot=1, fingerprint=old), "automatic")
        self.call({}, "--recycle")
        db = sqlite3.connect(self.root/"registry.sqlite3")
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT state FROM devices").fetchone(), ("revoked",))
        self.policy["recycleRevoked"] = True
        self.configure()
        with db:
            db.execute("UPDATE events SET fingerprint=NULL WHERE operation='revoked'")
        self.call({}, "--recycle")
        self.assertEqual(db.execute("SELECT count(*) FROM retired").fetchone(), (0,))
        with db:
            db.execute("UPDATE events SET fingerprint=? WHERE operation='revoked'", (old,))
        self.call({}, "--recycle")
        self.call({}, "--recycle")
        self.assertEqual(db.execute("SELECT fingerprint FROM retired").fetchall(), [(old,)])
        for table in ("automatic", "mobile", "devices"):
            self.assertEqual(db.execute("SELECT count(*) FROM "+table).fetchone(), (0,))
