"""Issue image-specific OpenVEX statements only for reproduced musl loaders."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

IMAGE = Path(__file__).resolve().parents[1] / "image"
VERSION = "1.2.6-r101"
LOADERS = {
    "x86_64": "90161223fc2739177f476daccb59dd672466a1c7e7d1551e83f4fba1a2e39734",
    "aarch64": "88cb5a967fa54029a1f59bcb5e43d2c8ebcfd52b4d81f4d8066aaced872f3ef2",
}
PATCHES = {
    "CVE-2026-40200": "1ee29f64f9ca8e8ad7c349779d661ff6b52126a27575d3586981357a52c406fb",
    "CVE-2026-6042": "1d0be2e72b9d5bd16546b923aa8af861d271322f01644716a81823bec4065c99",
}


def verify_patches(directory):
    series = (directory / "series").read_text().splitlines()
    for cve, digest in PATCHES.items():
        name = cve + ".patch"
        if series.count(name) != 1 or sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"review the musl backport for {cve}")


def statement_document(sbom, arch):
    """Do not transfer the assessment to a different revision, ABI or build."""
    packages = [p for p in sbom["packages"] if p["name"] == "musl"]
    if len(packages) != 1 or packages[0].get("versionInfo") != VERSION:
        raise ValueError("unreviewed or ambiguous musl package")
    purl = f"pkg:apk/fortis-node-os/musl@{VERSION}?arch={arch}&distro=fortis-node-os"
    if [r["referenceLocator"] for r in packages[0]["externalRefs"] if r["referenceType"] == "purl"] != [purl]:
        raise ValueError("unexpected musl package identity")
    path = f"lib/ld-musl-{arch}.so.1"
    loaders = [f for f in sbom["files"] if f["fileName"].lstrip("/") == path]
    if len(loaders) != 1 or [c["checksumValue"] for c in loaders[0]["checksums"]
                             if c["algorithm"] == "SHA256"] != [LOADERS[arch]]:
        raise ValueError("musl loader differs from the reproduced binary")
    verify_patches(IMAGE / "musl/patches")
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://fortisnet.io/node-os/vex/musl/{LOADERS[arch]}",
        "author": "FortisNet",
        "timestamp": "2026-12-14T17:10:00Z",
        "version": 1,
        "statements": [
            {"vulnerability": {"name": cve}, "products": [{"@id": purl}], "status": "fixed",
             "status_notes": f"Backport image/musl/patches/{cve}.patch in {path}, SHA-256 {LOADERS[arch]}"}
            for cve in PATCHES
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("architecture", choices=LOADERS)
    parser.add_argument("sbom", type=Path)
    args = parser.parse_args()
    print(json.dumps(statement_document(json.loads(args.sbom.read_bytes()), args.architecture), indent=2))
