"""Full internal HTTPS -> restricted issuer SSH -> Node OS SSH test. Run via ssh-test.sh."""
from contextlib import ExitStack
from pathlib import Path
import base64
import hashlib
import json
import secrets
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
        "-nodes", "-days", "1", "-subj", "/CN=enroll.fortisnet.io", "-addext",
        "subjectAltName=DNS:enroll.fortisnet.io", "-keyout", "tls.key", "-out", "tls.pem")
    read = lambda file: Path(file).read_bytes()
    state = volume(stack, "state", 10002, {
        **{f: read(f) for f in ["ca.key", "ca.pem", "server.pem", "gateway.identity"]},
        "admin.ip": ip.encode(), "gateway.hosts": ip.encode() + b" " + read("host.pub"),
        "accounts.json": b'{"slots":{"1":"test"},"gateway":"127.0.0.1","enrollmentHost":"enroll.fortisnet.io"}'})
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
    edge = start(stack, "edge", front, [tls + ":/run/tls:ro", sock + ":/run/enrollment:ro"],
                 "--network-alias", "enroll.fortisnet.io")

    def operator(action, **fields):
        return json.loads(docker("exec", "-i", "-u", "10002", issuer, "python3", "-I",
                                 "/opt/fortis/enrollment.py", "/srv/issuer", "test",
                                 data=json.dumps(dict(action=action, slot=1, **fields)).encode()))

    def post(payload, path="/v1/device"):
        code = """import http.client,ssl,sys
ctx=ssl.create_default_context(cadata=sys.argv[1])
c=http.client.HTTPSConnection("enroll.fortisnet.io",8443,context=ctx,timeout=55)
c.request("POST",sys.argv[2],body=sys.stdin.buffer.read(),headers={"Content-Type":"application/json"})
r=c.getresponse()
print(r.status)
if r.status==200: print(r.read().decode())"""
        response = docker("run", "--rm", "-i", "--network", front, "--entrypoint", "python3",
                          "fortiswire-api:qualification", "-c", code, read("tls.pem").decode(), path, data=payload)
        return response.partition("\n")[::2]

    try:
        invite = operator("app-invite")
        device = run("openssl", "pkey", "-in", "client.key", "-pubout", "-outform", "DER")
        proof = run("openssl", "dgst", "-sha256", "-sign", "client.key",
                    data=b"FortisWire enrollment v1\n" + base64.b64decode(invite["challenge"]) + device)
        request = json.dumps(dict(slot=1, challenge=invite["challenge"],
                                  device=base64.b64encode(device).decode(),
                                  proof=base64.b64encode(proof).decode())).encode()
        assert post(b"{}", "/admin")[0] == "404"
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
        for name in [edge, api, issuer]:
            cleanup("logs", "--tail", "10", name)
        raise


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    with ExitStack() as stack:
        main(stack)
