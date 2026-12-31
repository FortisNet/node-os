"""Bind each container assessment to reviewed package identities and exact ELF bytes."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from tools import musl_vex

IMAGE = Path(__file__).resolve().parents[1] / "image"
PATCHES = {
    "busybox/patches/CVE-2026-157325.patch": "bd9eedc95fb96f4101c1793ecc9227838b8c93bf031ff90cb582163f0f33d57e",
    "openssl/CVE-2026-120664.patch": "25dd46f37a9fb8a67df235d36a2d1a21c16c4da36401461fa6627470f0777f2e",
}
# The shell link and helper packages inherit BusyBox advisories by origin.
# Require the complete reviewed binary set before emitting any statement.
ORIGINS = {
    "busybox": ("1.37.0_p1-r102", ["busybox", "busybox-binsh", "busybox-suid", "ssl_client"]),
    "openssl": ("3.5.10-r101", ["libcrypto3", "libssl3"]),
}
FILES = ("bin/busybox", "bin/bbsuid", "usr/bin/ssl_client", "usr/lib/libcrypto.so.3", "usr/lib/libssl.so.3")


def reviewed_files(arch):
    data = json.loads((IMAGE / "runtime-security.json").read_bytes())[arch]
    if set(data) != set(FILES) or any(len(bytes.fromhex(h)) != 32 for h in data.values()):
        raise ValueError("invalid runtime digest list")
    return data


def statements(purl, origin):
    if origin == "busybox":
        yield {"vulnerability": {"name": "CVE-2026-157324"}, "products": [{"@id": purl}],
               "status": "not_affected", "justification": "vulnerable_code_not_present",
               "impact_statement": "BusyBox httpd and CGI are not compiled into this binary."}
        cve = "CVE-2026-157325"
    else:
        cve = "CVE-2026-120664"
    yield {"vulnerability": {"name": cve}, "products": [{"@id": purl}], "status": "fixed",
           "status_notes": f"Source backport {cve}.patch, matched to the reviewed Node OS binary digests."}


def statement_document(sbom, arch):
    result = musl_vex.statement_document(sbom, arch)
    evidence = reviewed_files(arch)
    for path, expected in PATCHES.items():
        if sha256((IMAGE / path).read_bytes()).hexdigest() != expected:
            raise ValueError(f"review changed patch {path}")
    for path, expected in evidence.items():
        files = [f for f in sbom["files"] if f["fileName"].lstrip("/") == path]
        if len(files) != 1 or [c["checksumValue"] for c in files[0]["checksums"]
                               if c["algorithm"] == "SHA256"] != [expected]:
            raise ValueError(f"unverified runtime binary {path}")
    for origin, (version, names) in ORIGINS.items():
        for name in names:
            packages = [p for p in sbom["packages"] if p["name"] == name]
            purl = f"pkg:apk/fortis-node-os/{name}@{version}?arch={arch}&distro=fortis-node-os"
            if name != origin:
                purl += f"&upstream={origin}"
            if len(packages) != 1 or packages[0]["versionInfo"] != version or [
                r["referenceLocator"] for r in packages[0]["externalRefs"] if r["referenceType"] == "purl"
            ] != [purl]:
                raise ValueError(f"unreviewed package {name}")
            result["statements"].extend(statements(purl, origin))
    fingerprint = sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()
    result.update({"@id": f"https://fortisnet.io/node-os/vex/runtime/{arch}/{fingerprint}",
                   "timestamp": "2026-12-31T09:00:00Z"})
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("architecture", choices=musl_vex.LOADERS)
    parser.add_argument("sbom", type=Path)
    args = parser.parse_args()
    print(json.dumps(statement_document(json.loads(args.sbom.read_bytes()), args.architecture), indent=2))
