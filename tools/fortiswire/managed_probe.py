"""Disposable internet-test client. Only replace the SSH transport with Docker stdin."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from enrollment import Authority, decoded, deliver as ssh, encoded, openssl, require


def main(server, gateway, action):
    def deliver(payload):
        return subprocess.run(["docker", "exec", "-i", server, "./fortiswired", "--manage"],
                              input=payload, check=True, capture_output=True, timeout=15).stdout

    db = sqlite3.connect("registry.sqlite3")
    authority = Authority(db, ssh if server == "ssh" else deliver)

    def call(verb, **fields):
        return authority.handle("probe", dict(action=verb, slot=1, **fields))

    if action == "grant":
        Path("accounts.json").write_text(json.dumps(dict(gateway=gateway, slots={"1": "probe"})))
        invite = call("invite")
        point = openssl("pkey", "-in", "client.key", "-pubout", "-outform", "DER")
        transcript = b"FortisWire enrollment v1\n" + decoded(invite["challenge"], 32) + point
        proof = openssl("dgst", "-sha256", "-sign", "client.key", data=transcript)
        envelope = call("issue", device=encoded(point), proof=encoded(proof))
        body = decoded(envelope["body"], 8192)
        Path("signature").write_bytes(decoded(envelope["signature"], 72))
        Path("issuer.pub").write_bytes(openssl("pkey", "-pubin", "-inform", "DER",
                                               data=decoded(invite["issuer"], 91)))
        openssl("dgst", "-sha256", "-verify", "issuer.pub", "-signature", "signature",
                data=b"FortisWire iOS profile v1\n" + body)
        profile = json.loads(body)
        require(profile["challenge"] == invite["challenge"] and profile["gateway"] == gateway
                and profile["slot"] == 1 and call("status")["state"] == "active")
        Path("managed.pem").write_bytes(openssl("x509", "-inform", "DER",
                                                data=decoded(profile["client"], 4096)))
    else:
        require(action == "revoke")
        require(call("revoke", fingerprint=call("status")["fingerprint"])["state"] == "revoked")
    db.close()
    print("Managed device", action, "confirmed")


if __name__ == "__main__":
    main(*sys.argv[1:])
