"""WSGI adapter for a TLS-only reverse proxy. No CA, SQLite or gateway access here."""
import base64
import json
import subprocess


def unique_fields(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError()
    return result


def validate_bytes(value, minimum, maximum):
    if not isinstance(value, str) or len(value) > 128:
        raise ValueError()
    raw = base64.b64decode(value, validate=True)
    if not minimum <= len(raw) <= maximum or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError()


def exchange(raw):
    # Dedicated ssh_config pins the issuer host and forced-command identity.
    return subprocess.run(["ssh", "-T", "-F", "/etc/fortis/enrollment_ssh_config",
                           "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
                           "-oIdentitiesOnly=yes", "-oConnectTimeout=5", "issuer"],
                          input=raw, capture_output=True, check=True, timeout=50).stdout


def application(env, respond):
    headers = [("Content-Type", "application/json"), ("Cache-Control", "no-store"),
               ("X-Content-Type-Options", "nosniff")]
    try:
        length = int(env.get("CONTENT_LENGTH") or "0")
        if (env["wsgi.url_scheme"] != "https" or env["REQUEST_METHOD"] != "POST"
                or env["PATH_INFO"] != "/api/enroll" or env.get("QUERY_STRING")
                or env.get("CONTENT_TYPE") != "application/json" or not 0 < length <= 2048
                or env.get("HTTP_TRANSFER_ENCODING")):
            raise ValueError()
        raw = env["wsgi.input"].read(length)
        if len(raw) != length:
            raise ValueError()
        device = json.loads(raw, object_pairs_hook=unique_fields)
        bootstrap = isinstance(device, dict) and set(device) == {"device"}
        if not bootstrap:
            if (not isinstance(device, dict) or set(device) != {"slot", "challenge", "device", "proof"}
                    or type(device["slot"]) is not int or not 1 <= device["slot"] <= 32):
                raise ValueError()
            validate_bytes(device["challenge"], 32, 32)
            validate_bytes(device["proof"], 8, 72)
        validate_bytes(device["device"], 91, 91)
        result = exchange(json.dumps(device, separators=(",", ":")).encode("ascii"))
        expected = {"slot", "challenge", "host", "issuer"} if bootstrap else {"body", "signature"}
        if len(result) > (1024 if bootstrap else 65536):
            raise ValueError()
        parsed = json.loads(result, object_pairs_hook=unique_fields)
        if not isinstance(parsed, dict) or set(parsed) != expected:
            raise ValueError()
    except (RecursionError, ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        respond("403 Forbidden", headers)
        return [b"{}"]
    respond("200 OK", headers)
    return [result]
