"""Full internal HTTPS -> restricted issuer SSH -> Node OS SSH test. Run via ssh-test.sh."""
from contextlib import ExitStack
from pathlib import Path
import base64
import hashlib
import json
import secrets
import os
import subprocess
import sys

prefix = "fw-" + secrets.token_hex(5)
gateway = sys.argv[1]


def run(*args, data=b""):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True, timeout=60).stdout


def docker(*args, **kwargs):
    return run("docker", *args, **kwargs).decode().strip()


def cleanup(*args):
    subprocess.run(["docker", *args], stdout=subprocess.DEVNULL, timeout=25)


def volume(stack, label, uid, files):
    name = docker("volume", "create", prefix + "-" + label)
    stack.callback(cleanup, "volume", "rm", name)
    for filename, content in files.items():
        docker("run", "--rm", "-i", "--network", "none", "-v", name + ":/keys", "alpine:3.24",
               "sh", "-ec", 'umask 077; cat > "/keys/$1"', "sh", filename, data=content)
    docker("run", "--rm", "--network", "none", "-v", name + ":/keys", "alpine:3.24",
           "sh", "-ec", 'chown -R "$1:$1" /keys; chmod 700 /keys', "sh", str(uid))
    return name


def start(stack, role, network, mounts, *extra):
    name = prefix + "-" + role
    args = ["run", "-d", "--name", name, "--network", network, "--read-only", "--tmpfs", "/tmp",
            "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "128m"]
    if role != "issuer":
        args.extend(["--cap-drop", "ALL"])
    for mount in mounts:
        args.extend(["-v", mount])
    docker(*args, *extra, "fortiswire-" + role + ":qualification")
    stack.callback(cleanup, "rm", "-f", name)
    return name


def main(stack):
    # Web containers only share a Unix socket. Only the issuer can reach the gateway.
    def net(label):
        name = prefix + "-" + label
        docker("network", "create", "--internal", name)
        stack.callback(cleanup, "network", "rm", name)
        return name

    front, back, admin = net("front"), net("back"), net("admin")
    docker("network", "disconnect", "none", gateway)
    docker("network", "connect", admin, gateway)
    stack.callback(cleanup, "network", "disconnect", admin, gateway)
    ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", gateway)
    docker("exec", gateway, "/usr/sbin/sshd")
    for key in ["issuer", "web"]:
        run("ssh-keygen", "-qt", "ed25519", "-N", "", "-f", key)
    run("openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-days", "1", "-subj", "/CN=vpn.fortisnet.io", "-addext",
        "subjectAltName=DNS:vpn.fortisnet.io", "-keyout", "tls.key", "-out", "tls.pem")
    read = lambda file: Path(file).read_bytes()
    website = os.getenv("FW_PAGE_IMAGE")
    account = "automatic" if website else "test"
    policy = dict(slots={"1": account}, gateway="127.0.0.1",
                  enrollmentHost="vpn.fortisnet.io", automaticSlots=[1] if website else [])
    state = volume(stack, "state", 10002, {
        **{f: read(f) for f in ["ca.key", "ca.pem", "server.pem", "gateway.identity"]},
        "admin.ip": ip.encode(), "gateway.hosts": ip.encode() + b" " + read("host.pub"),
        "accounts.json": json.dumps(policy).encode(), "automatic.key": secrets.token_bytes(32)})
    host = volume(stack, "issuer", 0, {
        "host": read("issuer"), "authorized_keys": b'restrict,command="/usr/bin/python3 -I '
        b'/opt/fortis/enrollment.py /srv/issuer --device" ' + read("web.pub")})
    # OpenSSH checks authorized_keys as the unprivileged account.
    docker("run", "--rm", "--network", "none", "-v", host + ":/auth", "alpine:3.24", "sh", "-ec",
           "chmod 711 /auth; chmod 644 /auth/authorized_keys")
    identity = volume(stack, "web", 10001, {
        "issuer.identity": read("web"), "issuer.hosts": b"issuer " + read("issuer.pub")})
    tls = volume(stack, "tls", 10001, {"fullchain.pem": read("tls.pem"), "key.pem": read("tls.key")})
    sock = volume(stack, "socket", 10001, {})
    issuer = start(stack, "issuer", back, [host + ":/run/issuer:ro", state + ":/srv/issuer"],
                   "--network-alias", "issuer")
    docker("network", "connect", admin, issuer)
    api = start(stack, "api", back, [identity + ":/run/web:ro", sock + ":/run/enrollment"])
    if website:
        ingress = volume(stack, "edge", 10001, {})
        edge = start(stack, "socket", "none", [ingress + ":/run/edge", sock + ":/run/enrollment:ro"])
        page = prefix + "-page"
        docker("run", "-d", "--name", page, "--network", front, "--network-alias", "vpn.fortisnet.io",
               "--read-only", "--cap-drop", "ALL", "--tmpfs", "/data:uid=10001,gid=10001",
               "--tmpfs", "/config:uid=10001,gid=10001", "--tmpfs", "/tmp",
               "-v", ingress + ":/run/edge:ro", "-v", tls + ":/run/tls:ro",
               "-e", "ENROLLMENT_ENABLED=true", "--entrypoint", "sh", website, "-ec",
               r"sed '/root \* \/srv/a\  tls /run/tls/fullchain.pem /run/tls/key.pem' "
               "/etc/caddy/Caddyfile >/tmp/Caddyfile; exec caddy run --config /tmp/Caddyfile")
        stack.callback(cleanup, "rm", "-f", page)
    else:
        edge = start(stack, "edge", front, [tls + ":/run/tls:ro", sock + ":/run/enrollment:ro"],
                     "--network-alias", "vpn.fortisnet.io")

    def operator(action, **fields):
        return json.loads(docker("exec", "-i", "-u", "10002", issuer, "python3", "-I",
                                 "/opt/fortis/enrollment.py", "/srv/issuer", account,
                                 data=json.dumps(dict(action=action, slot=1, **fields)).encode()))

    def post(payload, path="/api/enroll"):
        code = """import http.client,ssl,sys
ctx=ssl.create_default_context(cadata=sys.argv[1])
c=http.client.HTTPSConnection("vpn.fortisnet.io",8443,context=ctx,timeout=55)
c.request("POST",sys.argv[2],body=sys.stdin.buffer.read(),headers={"Content-Type":"application/json"})
r=c.getresponse()
print(r.status)
if r.status==200: print(r.read().decode())"""
        response = docker("run", "--rm", "-i", "--network", front, "--entrypoint", "python3",
                          "fortiswire-api:qualification", "-c", code, read("tls.pem").decode(), path, data=payload)
        return response.partition("\n")[::2]

    try:
        device = run("openssl", "pkey", "-in", "client.key", "-pubout", "-outform", "DER")
        if website:
            status, raw = post(json.dumps(dict(device=base64.b64encode(device).decode())).encode())
            assert status == "200", status
            invite = json.loads(raw)
            assert invite["host"] == "vpn.fortisnet.io" and invite["slot"] == 1
        else:
            invite = operator("app-invite")
        proof = run("openssl", "dgst", "-sha256", "-sign", "client.key",
                    data=b"FortisWire enrollment v1\n" + base64.b64decode(invite["challenge"]) + device)
        request = json.dumps(dict(slot=1, challenge=invite["challenge"],
                                  device=base64.b64encode(device).decode(),
                                  proof=base64.b64encode(proof).decode())).encode()
        assert post(b"{}", "/admin")[0] == ("405" if website else "404")
        assert post(b"x" * 2049)[0] == "413"
        assert post(b'{"action":"revoke"}')[0] == "403"
        status, response = post(request)
        assert status == "200", status
        profile = json.loads(base64.b64decode(json.loads(response)["body"]))
        digest = hashlib.sha256(base64.b64decode(profile["client"])).hexdigest()
        assert operator("status") == dict(state="active", fingerprint=digest)
        assert post(request) == ("200", response)
        assert operator("revoke", fingerprint=digest)["state"] == "revoked"
        assert post(request)[0] == "403"
        docker("exec", gateway, "test", "-f", "/var/lib/fortis/fortiswire/deny-" + digest)
        print("HTTPS enrollment, both SSH hops, retry, durable revocation and replay rejection passed.")
    except Exception:
        for name in [edge, api, issuer] + ([page] if website else []):
            cleanup("logs", "--tail", "10", name)
        raise


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    with ExitStack() as stack:
        main(stack)
