"""Single-gateway enrollment authority. Run as an SSH forced command on a separate issuer host."""
import base64
import binascii
import hashlib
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


def deliver(message):
    # No account input ever becomes an SSH argument, host name or command.
    return subprocess.run(["ssh", "-F", "/dev/null", "-T", "-oBatchMode=yes",
                           "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes",
                           "-oUserKnownHostsFile=./gateway.hosts", "-oGlobalKnownHostsFile=/dev/null",
                           "-oConnectTimeout=5", "-i", "./gateway.identity",
                           "fortis@" + str(ipaddress.IPv4Address(Path("admin.ip").read_text().strip())),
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
            CREATE TABLE IF NOT EXISTS events(
              at INTEGER NOT NULL, account TEXT NOT NULL, slot INTEGER NOT NULL,
              operation TEXT NOT NULL, fingerprint TEXT);
        """)

    def event(self, row, operation):
        self.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
                        (int(self.clock()), row["account"], row["slot"], operation, row["fingerprint"]))

    def device(self, slot):
        return self.db.execute("SELECT * FROM devices WHERE slot=?", (slot,)).fetchone()

    def handle(self, account, request):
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
            if action == "invite":
                require(not row or row["state"] == "revoked" or
                        (row["account"] == account and row["state"] in ("issuing", "pending") and
                         now >= row["created"] + TTL))
                issuer = openssl("pkey", "-in", "ca.key", "-pubout", "-outform", "DER")
                require(len(issuer) == 91)
                challenge = os.urandom(32)
                self.db.execute("DELETE FROM devices WHERE slot=?", (slot,))
                self.db.execute("INSERT INTO devices(slot,account,challenge,created,state) VALUES(?,?,?,?,'pending')",
                                (slot, account, challenge, now))
                self.event(self.device(slot), "invite")
                return dict(issuer=encoded(issuer), challenge=encoded(challenge))
            require(row and row["account"] == account)
            if action == "status":
                return dict(state=row["state"], fingerprint=row["fingerprint"])
            if action == "issue":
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
            profile, pem, fingerprint = self.sign(row, request, str(gateway))
            with self.db:
                updated = self.db.execute("""UPDATE devices SET state='grant',profile=?,pem=?,fingerprint=?
                  WHERE slot=? AND challenge=? AND state='issuing'""",
                  (profile, pem, fingerprint, slot, row["challenge"]))
                require(updated.rowcount == 1)
                self.event(self.device(slot), "signed")
        return self.sync(slot, account, row["challenge"])

    def sync(self, slot, account, challenge):
        # Never hold the database write lock across an SSH round trip.
        # Gateway tombstones reject grants delivered after revocation. Accept
        # replies only for the same invitation and a still-current operation.
        row = self.device(slot)
        require(row and row["challenge"] == challenge and row["account"] == account)
        verb = row["state"]
        if verb == "active":
            return json.loads(row["profile"])
        require(verb in ("grant", "revoke"))
        line = f"{verb} {slot} {row['fingerprint']}\n".encode("ascii")
        reply = self.send(line + (row["pem"] if verb == "grant" else b""))
        require(reply == b"ok " + line)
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
    def sign(row, request, gateway):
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
        body = json.dumps(dict(challenge=encoded(row["challenge"]), gateway=gateway, slot=row["slot"],
                               dual=False, client=encoded(der),
                               ca=encoded(openssl("x509", "-in", "ca.pem", "-outform", "DER")),
                               server=encoded(openssl("x509", "-in", "server.pem", "-outform", "DER"))),
                          separators=(",", ":")).encode()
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
    print(json.dumps(authority.handle(sys.argv[2], json.loads(raw))))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, binascii.Error, sqlite3.Error, subprocess.SubprocessError):
        sys.exit("Enrollment failed. Check status before retrying.")
