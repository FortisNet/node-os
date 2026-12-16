"""Disposable internet-test client. Renew before connecting with the replacement pin."""
import json
import ipaddress
import re
from pathlib import Path
import sqlite3
import subprocess
import sys

from test_support.enrollment import Authority, decoded, deliver as ssh, encoded, openssl, require


def main(server, gateway, action, *staging):
    def deliver(payload):
        if server == "staging":
            known, identity, tag = staging
            require(re.fullmatch("fwtest[a-zA-Z0-9]{8}", tag))
            peer = str(ipaddress.IPv4Address(gateway))
            return subprocess.run(["ssh", "-T", "-i", identity, "-oStrictHostKeyChecking=yes",
                                   "-oUserKnownHostsFile=" + known, "-oIdentitiesOnly=yes",
                                   "-oBatchMode=yes", "-oConnectTimeout=8", "alpine@" + peer,
                                   "doas", "-n", "chroot", "/." + tag, "/fortiswired", "--manage"],
                                  input=payload, check=True, stdout=subprocess.PIPE, timeout=20).stdout
        return subprocess.run(["docker", "exec", "-i", server, "./fortiswired", "--manage"],
                              input=payload, check=True, capture_output=True, timeout=15).stdout

    db = sqlite3.connect("registry.sqlite3")
    authority = Authority(db, ssh if server == "ssh" else deliver)

    def call(verb, **fields):
        return authority.handle("probe", dict(action=verb, slot=1, **fields))

    if action == "grant":
        Path("accounts.json").write_text(json.dumps(dict(
            gateway=gateway, slots={"1": "probe"}, enrollmentHost="vpn.fortisnet.io")))
        invite = call("app-invite")
        point = openssl("pkey", "-in", "client.key", "-pubout", "-outform", "DER")

        def exchange(challenge):
            transcript = b"FortisWire enrollment v1\n" + decoded(challenge, 32) + point
            proof = openssl("dgst", "-sha256", "-sign", "client.key", data=transcript)
            return authority.exchange(dict(slot=1, challenge=challenge, device=encoded(point), proof=encoded(proof)))

        first = json.loads(decoded(exchange(invite["challenge"])["body"], 8192))
        authority.clock = lambda: first["renewAfter"]
        envelope = exchange(first["nextChallenge"])
        require(exchange(first["nextChallenge"]) == envelope)
        body = decoded(envelope["body"], 8192)
        Path("signature").write_bytes(decoded(envelope["signature"], 72))
        Path("issuer.pub").write_bytes(openssl("pkey", "-pubin", "-inform", "DER",
                                               data=decoded(invite["issuer"], 91)))
        openssl("dgst", "-sha256", "-verify", "issuer.pub", "-signature", "signature",
                data=b"FortisWire iOS profile v1\n" + body)
        profile = json.loads(body)
        require(profile["challenge"] == first["nextChallenge"] and profile["client"] != first["client"] and profile["gateway"] == gateway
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
