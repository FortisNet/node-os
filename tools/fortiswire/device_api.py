"""WSGI adapter for a TLS-only reverse proxy. No CA, SQLite or gateway access here."""
import json
import subprocess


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
                or env["PATH_INFO"] != "/v1/device" or env.get("QUERY_STRING")
                or env.get("CONTENT_TYPE") != "application/json" or not 0 < length <= 2048
                or env.get("HTTP_TRANSFER_ENCODING")):
            raise ValueError()
        raw = env["wsgi.input"].read(length)
        if len(raw) != length:
            raise ValueError()
        device = json.loads(raw)
        if (not isinstance(device, dict) or set(device) != {"slot", "challenge", "device", "proof"}
                or type(device["slot"]) is not int or not 1 <= device["slot"] <= 32
                or any(not isinstance(device[k], str) or not 0 < len(device[k]) <= 128
                       for k in ("challenge", "device", "proof"))):
            raise ValueError()
        result = exchange(json.dumps(device, separators=(",", ":")).encode("ascii"))
        if len(result) > 65536 or set(json.loads(result)) != {"body", "signature"}:
            raise ValueError()
    except (RecursionError, ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        respond("403 Forbidden", headers)
        return [b"{}"]
    respond("200 OK", headers)
    return [result]
