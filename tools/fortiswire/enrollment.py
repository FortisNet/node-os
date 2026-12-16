"""Gateway pool enrollment authority. Run as an SSH forced command on a separate issuer host."""
from concurrent.futures import ThreadPoolExecutor
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

ISSUE = Path(__file__).resolve().with_name("issue-device.sh")
TTL = 600
RENEW_AFTER = 18 * 3600


def require(condition):
    if not condition:
        raise ValueError("request rejected")


def encoded(data):
    return base64.b64encode(data).decode("ascii")


def decoded(value, maximum):
    require(isinstance(value, str) and len(value) <= 4 * maximum)
    data = base64.b64decode(value, validate=True)
    require(0 < len(data) <= maximum and encoded(data) == value)
    return data


def openssl(*args, data=b""):
    return subprocess.run(["openssl", *args], input=data, check=True, timeout=5,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout


def pool(primary):
    path = Path("failover.json")
    if not path.exists():
        return {}
    cfg = json.loads(path.read_text())
    require(cfg["primary"] == primary and isinstance(cfg["location"], str)
            and 0 < len(cfg["location"]) <= 70 and cfg["location"].strip() == cfg["location"])
    peers = cfg["backups"]
    require(isinstance(peers, list) and 1 <= len(peers) <= 3)
    keys = {openssl("x509", "-in", "server.pem", "-noout", "-pubkey")}
    pins = {}
    for peer in peers:
        addr = ipaddress.IPv4Address(peer)
        require(str(addr) == peer and addr.is_global and not addr.is_multicast and peer != primary)
        pem = f"backups/{peer}.pem"
        openssl("verify", "-CAfile", "ca.pem", "-purpose", "sslserver",
                "-verify_hostname", "server.test", pem)
        require(b"TLS Web Server Authentication" in openssl(
            "x509", "-in", pem, "-noout", "-ext", "extendedKeyUsage"))
        key = openssl("x509", "-in", pem, "-noout", "-pubkey")
        require(key not in keys)
        keys.add(key)
        pins[peer] = encoded(openssl("x509", "-in", pem, "-outform", "DER"))
    return dict(location=cfg["location"], backups=pins)


def deliver(message, peer=None):
    admin = Path("admin.ip") if peer is None else Path("backups", str(ipaddress.IPv4Address(peer)) + ".ip")
    # No account input ever becomes an SSH argument, host name or command.
    return subprocess.run(["ssh", "-F", "/dev/null", "-T", "-oBatchMode=yes",
                           "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes",
                           "-oUserKnownHostsFile=./gateway.hosts", "-oGlobalKnownHostsFile=/dev/null",
                           "-oConnectTimeout=5", "-i", "./gateway.identity",
                           "fortis@" + str(ipaddress.IPv4Address(admin.read_text().strip())),
                           "doas", "-n", "/usr/libexec/fortis/fortiswired", "--manage"],
                          input=message, capture_output=True, check=True, timeout=15).stdout


class Authority:
    def __init__(self, connection, send=deliver, clock=time.time):
        self.db, self.send, self.clock = connection, send, clock
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS devices(
              slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 1 AND 32),
              account TEXT NOT NULL, challenge BLOB UNIQUE NOT NULL, created INTEGER NOT NULL,
              state TEXT NOT NULL CHECK(state IN ('pending','issuing','grant','active','revoke','revoked')),
              fingerprint TEXT UNIQUE, pem BLOB, profile TEXT);
            CREATE TABLE IF NOT EXISTS mobile(
              slot INTEGER PRIMARY KEY, challenge BLOB UNIQUE NOT NULL,
              successor BLOB UNIQUE NOT NULL, previous TEXT);
            CREATE TABLE IF NOT EXISTS events(
              at INTEGER NOT NULL, account TEXT NOT NULL, slot INTEGER NOT NULL,
              operation TEXT NOT NULL, fingerprint TEXT);
            CREATE TABLE IF NOT EXISTS automatic(
              digest BLOB PRIMARY KEY, slot INTEGER UNIQUE NOT NULL);
        """)

    def event(self, row, operation):
        self.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
                        (int(self.clock()), row["account"], row["slot"], operation, row["fingerprint"]))

    def device(self, slot):
        return self.db.execute("SELECT * FROM devices WHERE slot=?", (slot,)).fetchone()

    def handle(self, account, request, expected=None):
        # The account comes from the key-bound forced command, never from JSON.
        require(re.fullmatch("[a-z0-9][a-z0-9-]{0,47}", account) and isinstance(request, dict))
        slot, action = request.get("slot"), request.get("action")
        require(type(slot) is int and 1 <= slot <= 32)
        policy = json.loads(Path("accounts.json").read_bytes())
        require(policy["slots"].get(str(slot)) == account)
        gateway = ipaddress.IPv4Address(policy["gateway"])
        require(not gateway.is_unspecified and not gateway.is_multicast)
        fields = {"action", "slot"}
        if action == "issue":
            fields |= {"device", "proof"}
        elif action == "revoke":
            fields.add("fingerprint")
        require(set(request) == fields)
        now = int(self.clock())
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.device(slot)
            if action in ("invite", "app-invite"):
                require(not row or row["state"] == "revoked" or
                        (row["account"] == account and row["state"] in ("issuing", "pending") and
                         now >= row["created"] + TTL))
                issuer = openssl("pkey", "-in", "ca.key", "-pubout", "-outform", "DER")
                require(len(issuer) == 91)
                challenge = os.urandom(32)
                self.db.execute("DELETE FROM mobile WHERE slot=?", (slot,))
                self.db.execute("DELETE FROM devices WHERE slot=?", (slot,))
                self.db.execute("INSERT INTO devices(slot,account,challenge,created,state) VALUES(?,?,?,?,'pending')",
                                (slot, account, challenge, now))
                self.event(self.device(slot), "invite")
                invitation = dict(issuer=encoded(issuer), challenge=encoded(challenge))
                if action == "app-invite":
                    host = policy["enrollmentHost"]
                    require(host == "vpn.fortisnet.io")
                    self.db.execute("INSERT INTO mobile VALUES(?,?,?,NULL)", (slot, challenge, os.urandom(32)))
                    invitation.update(host=host, slot=slot)
                return invitation
            require(row and row["account"] == account)
            if action == "status":
                return dict(state=row["state"], fingerprint=row["fingerprint"])
            if action == "issue":
                mobile = self.mobile(slot)
                require((expected is None and mobile is None) or
                        (mobile and expected == row["challenge"] == mobile["challenge"]))
                require(row["state"] == "pending" and 0 <= now - row["created"] < TTL)
                self.db.execute("UPDATE devices SET state='issuing' WHERE slot=?", (slot,))
                self.event(row, "claim")
            elif action == "revoke":
                require(row["fingerprint"] and request["fingerprint"] == row["fingerprint"])
                if row["state"] == "revoked":
                    return dict(state="revoked")
                self.db.execute("UPDATE devices SET state='revoke' WHERE slot=?", (slot,))
                self.event(row, "revoke-requested")
            else:
                require(action == "retry" and row["state"] in ("grant", "revoke", "active"))
        # Commit the claim before proof verification, even if the signer crashes.
        if action == "issue":
            profile, pem, fingerprint = self.sign(row, request, str(gateway), mobile["successor"] if mobile else None)
            with self.db:
                updated = self.db.execute("""UPDATE devices SET state='grant',profile=?,pem=?,fingerprint=?
                  WHERE slot=? AND challenge=? AND state='issuing'""",
                  (profile, pem, fingerprint, slot, row["challenge"]))
                require(updated.rowcount == 1)
                self.event(self.device(slot), "signed")
        return self.sync(slot, account, row["challenge"], device_only=expected is not None)

    def mobile(self, slot):
        return self.db.execute("SELECT * FROM mobile WHERE slot=?", (slot,)).fetchone()

    @staticmethod
    def automatic_slots(policy):
        slots = policy.get("automaticSlots")
        require(policy.get("enrollmentHost") == "vpn.fortisnet.io" and isinstance(slots, list)
                and slots and all(type(s) is int and 1 <= s <= 32 and
                                  policy["slots"].get(str(s)) == "automatic" for s in slots))
        return slots

    @staticmethod
    def ticket(device, slot, now):
        secret = Path("automatic.key").read_bytes()
        require(len(secret) == 32)
        stamp = now.to_bytes(8, "big")
        mac = hmac.digest(secret, b"FortisWire automatic v1\n" + stamp + bytes([slot]) + device, "sha256")
        return stamp + mac[:24]

    def bootstrap(self, request):
        # A challenge alone reserves no capacity. Only a proven key can claim a slot.
        policy = json.loads(Path("accounts.json").read_bytes())
        slots = self.automatic_slots(policy)
        device = decoded(request["device"], 91)
        require(len(device) == 91)
        require(device.startswith(bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")))
        openssl("pkey", "-pubin", "-inform", "DER", "-pubcheck", "-noout", data=device)
        known = self.db.execute("SELECT slot FROM automatic WHERE digest=?",
                                (hashlib.sha256(device).digest(),)).fetchone()
        if known:
            slot = known["slot"]
            row = self.device(slot)
            require(slot in slots and row and row["account"] == "automatic"
                    and row["state"] in ("grant", "active"))
            challenge = row["challenge"]
        else:
            slot = next((s for s in slots if not self.device(s)), None)
            require(slot is not None)
            challenge = self.ticket(device, slot, int(self.clock()))
        issuer = openssl("pkey", "-in", "ca.key", "-pubout", "-outform", "DER")
        return dict(slot=slot, issuer=encoded(issuer), host=policy["enrollmentHost"],
                    challenge=encoded(challenge))

    def claim(self, request, slot, challenge):
        policy = json.loads(Path("accounts.json").read_bytes())
        require(slot in self.automatic_slots(policy) and len(challenge) == 32)
        device = decoded(request["device"], 91)
        now = int(self.clock())
        created = int.from_bytes(challenge[:8], "big")
        require(0 <= now - created < TTL and
                hmac.compare_digest(challenge, self.ticket(device, slot, created)))
        gateway = ipaddress.IPv4Address(policy["gateway"])
        require(not gateway.is_unspecified and not gateway.is_multicast)
        successor = os.urandom(32)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            require(not self.device(slot))
            self.db.execute("INSERT INTO automatic VALUES(?,?)", (hashlib.sha256(device).digest(), slot))
            # Signing verifies the P-256 proof. Roll back both records on any failure.
            profile, pem, fingerprint = self.sign(dict(slot=slot, challenge=challenge, created=now),
                                                  request, str(gateway), successor)
            self.db.execute("INSERT INTO devices VALUES(?, 'automatic', ?, ?, 'grant', ?, ?, ?)",
                            (slot, challenge, now, fingerprint, pem, profile))
            self.db.execute("INSERT INTO mobile VALUES(?,?,?,NULL)", (slot, challenge, successor))
            self.event(self.device(slot), "signed")
        return self.sync(slot, "automatic", challenge, device_only=True)

    def exchange(self, request):
        """Device-only capability. No account, administrative action or target address from the web."""
        if isinstance(request, dict) and set(request) == {"device"}:
            return self.bootstrap(request)
        require(isinstance(request, dict) and set(request) == {"slot", "challenge", "device", "proof"})
        slot = request["slot"]
        require(type(slot) is int and 1 <= slot <= 32)
        challenge = decoded(request["challenge"], 32)
        row, mobile = self.device(slot), self.mobile(slot)
        if row is None:
            return self.claim(request, slot, challenge)
        require(row and mobile and mobile["challenge"] == row["challenge"])
        policy = json.loads(Path("accounts.json").read_bytes())
        account = row["account"]
        require(policy["slots"].get(str(slot)) == account)
        now = int(self.clock())
        if row["state"] == "pending":
            return self.handle(account, dict(action="issue", slot=slot, device=request["device"],
                                              proof=request["proof"]), expected=challenge)
        require(row["state"] in ("grant", "active") and
                challenge in (row["challenge"], mobile["successor"]))
        # Authenticate retries against the exact public key already admitted.
        pub = openssl("x509", "-noout", "-pubkey", data=row["pem"])
        device = openssl("pkey", "-pubin", "-outform", "DER", data=pub)
        require(device == decoded(request["device"], 91))
        if challenge == row["challenge"]:
            with tempfile.TemporaryDirectory(dir=".") as tmp:
                key, sig = Path(tmp) / "key", Path(tmp) / "proof"
                key.write_bytes(pub)
                sig.write_bytes(decoded(request["proof"], 72))
                openssl("dgst", "-sha256", "-verify", str(key), "-signature", str(sig),
                        data=b"FortisWire enrollment v1\n" + challenge + device)
            return self.sync(slot, account, challenge, device_only=True)
        age = now - row["created"]
        require(row["state"] == "active" and RENEW_AFTER <= age)
        if age >= 86400:
            # Opt-in only behind an authenticated account bridge. One exact
            # retired fingerprint may identify the key for a new issuance.
            # The expired certificate never authorizes traffic.
            allowed = policy.get("recoveryFingerprints", {})
            require(account == "automatic" and slot in self.automatic_slots(policy)
                    and age < 7 * 86400 and isinstance(allowed, dict)
                    and allowed.get(str(slot)) == row["fingerprint"])
            der = openssl("x509", "-outform", "DER", data=row["pem"])
            require(hashlib.sha256(der).hexdigest() == row["fingerprint"])
            # The existing sign() path checks the fresh proof over the
            # successor challenge, and validates the current server identity.
        else:
            openssl("verify", "-CAfile", "ca.pem", "-purpose", "sslclient", data=row["pem"])
        old = json.loads(decoded(json.loads(row["profile"])["body"], 49152))
        require(policy["gateway"] == old["gateway"] and
                encoded(openssl("x509", "-in", "server.pem", "-outform", "DER")) == old["server"])
        successor = os.urandom(32)
        profile, pem, fingerprint = self.sign({"slot": slot, "challenge": challenge, "created": now},
                                               request, old["gateway"], successor, include_pool="backups" in old)
        new = json.loads(decoded(json.loads(profile)["body"], 49152))
        require(all(old.get(k) == new.get(k) for k in ("location", "backups")))
        # Sign outside the lock. Only the still-active generation may publish.
        with self.db:
            changed = self.db.execute("""UPDATE devices SET challenge=?,created=?,state='grant',
                profile=?,pem=?,fingerprint=? WHERE slot=? AND state='active' AND fingerprint=?""",
                (challenge, now, profile, pem, fingerprint, slot, row["fingerprint"]))
            require(changed.rowcount == 1)
            self.db.execute("UPDATE mobile SET challenge=?,successor=?,previous=? WHERE slot=?",
                            (challenge, successor, row["fingerprint"], slot))
            self.event(self.device(slot), "renew")
        return self.sync(slot, account, challenge, device_only=True)

    def distribute(self, row, message):
        # Persist membership in the issued envelope. A config edit must never
        # remove a revocation destination or add an unapproved grant target.
        body = json.loads(decoded(json.loads(row["profile"])["body"], 49152))
        expected = b"ok " + message.splitlines(keepends=True)[0]
        peers = [None, *body.get("backups", {})]

        def acknowledged(peer):
            try:
                reply = self.send(message) if peer is None else self.send(message, peer)
                return reply == expected
            except (OSError, ValueError, subprocess.SubprocessError):
                return False

        # One 15-second SSH deadline per round even for a four-gateway pool.
        # Collect every reply before reducing so failed peers never suppress revokes.
        if self.send is deliver and len(peers) > 1:
            with ThreadPoolExecutor(max_workers=len(peers)) as workers:
                replies = list(workers.map(acknowledged, peers))
        else:
            replies = [acknowledged(peer) for peer in peers]
        return all(replies)

    def sync(self, slot, account, challenge, device_only=False):
        # Never hold the database write lock across an SSH round trip.
        # Gateway tombstones reject grants delivered after revocation. Accept
        # replies only for the same invitation and a still-current operation.
        row = self.device(slot)
        require(row and row["challenge"] == challenge and row["account"] == account)
        verb = row["state"]
        if verb == "active":
            return json.loads(row["profile"])
        require(verb == "grant" or (verb == "revoke" and not device_only))
        mobile = self.mobile(slot)
        retired = True
        if mobile and mobile["challenge"] == challenge and mobile["previous"]:
            # A revoke during replacement must retire BOTH generations.
            retire = f"revoke {slot} {mobile['previous']}\n".encode("ascii")
            retired = self.distribute(row, retire)
            require(retired or verb == "revoke")
            if retired:
                with self.db:
                    self.db.execute("UPDATE mobile SET previous=NULL WHERE slot=? AND challenge=?", (slot, challenge))
        current = self.device(slot)
        require(current and current["challenge"] == challenge and current["state"] == verb)
        line = f"{verb} {slot} {row['fingerprint']}\n".encode("ascii")
        applied = self.distribute(row, line + (row["pem"] if verb == "grant" else b""))
        require(applied and retired)
        state = "active" if verb == "grant" else "revoked"
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            current = self.device(slot)
            require(current and current["challenge"] == challenge and current["account"] == account
                    and current["state"] in (verb, state))
            if current["state"] == verb:
                self.db.execute("UPDATE devices SET state=? WHERE slot=?", (state, slot))
                self.event(row, state)
            return json.loads(row["profile"]) if state == "active" else dict(state=state)

    def retry_revocations(self):
        # Local maintenance only. A missed response must never require the
        # original operator to remain online. Never publish a queued grant.
        pending = self.db.execute("SELECT slot,account,challenge FROM devices WHERE state='revoke'").fetchall()
        failed = []
        for row in pending:
            try:
                result = self.sync(row["slot"], row["account"], row["challenge"])
                require(result == dict(state="revoked"))
            except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
                failed.append(row["slot"])
        return failed

    @staticmethod
    def sign(row, request, gateway, successor=None, *, include_pool=True):
        device, proof = decoded(request["device"], 91), decoded(request["proof"], 72)
        openssl("verify", "-CAfile", "ca.pem", "-purpose", "sslserver",
                "-verify_hostname", "server.test", "server.pem")
        require(b"TLS Web Server Authentication" in openssl(
            "x509", "-in", "server.pem", "-noout", "-ext", "extendedKeyUsage"))
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            work = Path(tmp)
            for name in ("ca.key", "ca.pem"):
                (work / name).symlink_to(Path(name).resolve())
            for name, data in (("challenge", row["challenge"]), ("device.der", device), ("proof", proof)):
                (work / name).write_bytes(data)
            subprocess.run(["sh", str(ISSUE)], cwd=work, check=True, timeout=10,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            pem = (work / "device.pem").read_bytes()
        der = openssl("x509", "-outform", "DER", data=pem)
        refresh = {} if successor is None else dict(nextChallenge=encoded(successor),
                                                    renewAfter=row["created"] + RENEW_AFTER)
        peers = pool(gateway) if include_pool else {}
        body = json.dumps(dict(**refresh, **peers, challenge=encoded(row["challenge"]), gateway=gateway, slot=row["slot"],
                               dual=False, client=encoded(der),
                               ca=encoded(openssl("x509", "-in", "ca.pem", "-outform", "DER")),
                               server=encoded(openssl("x509", "-in", "server.pem", "-outform", "DER"))),
                          separators=(",", ":")).encode()
        require(len(body) <= 36000)
        signature = openssl("dgst", "-sha256", "-sign", "ca.key", data=b"FortisWire iOS profile v1\n" + body)
        return json.dumps(dict(body=encoded(body), signature=encoded(signature))), pem, hashlib.sha256(der).hexdigest()


def main():
    signal.alarm(45)
    os.umask(0o077)
    require(len(sys.argv) == 3)
    os.chdir(sys.argv[1])
    state = Path(".").stat()
    require(state.st_uid == os.geteuid() and not state.st_mode & 0o077)
    if sys.argv[2] == "--retry-revocations":
        signal.alarm(600)
        require(Path("registry.sqlite3").is_file())
        failed = Authority(sqlite3.connect("registry.sqlite3")).retry_revocations()
        if failed:
            sys.exit(f"Unconfirmed revocation slots {failed}")
        return
    raw = sys.stdin.buffer.read(2049)
    require(len(raw) <= 2048)
    authority = Authority(sqlite3.connect("registry.sqlite3"))
    request = json.loads(raw)
    result = authority.exchange(request) if sys.argv[2] == "--device" else authority.handle(sys.argv[2], request)
    print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, binascii.Error, sqlite3.Error, subprocess.SubprocessError):
        sys.exit("Enrollment failed. Check status before retrying.")
