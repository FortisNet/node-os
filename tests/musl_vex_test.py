"""Ensure VEX evidence cannot carry over to an unreviewed image."""
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import musl_vex, package_userspace
from tools.fetch_sources import load_sources


def inventory(arch):
    ref = {"referenceType": "purl", "referenceLocator":
           f"pkg:apk/fortis-node-os/musl@1.2.6-r101?arch={arch}&distro=fortis-node-os"}
    return {
        "packages": [{"name": "musl", "versionInfo": "1.2.6-r101", "externalRefs": [ref]}],
        "files": [{"fileName": f"lib/ld-musl-{arch}.so.1",
                   "checksums": [{"algorithm": "SHA256", "checksumValue": musl_vex.LOADERS[arch]}]}],
    }


class MuslTest(unittest.TestCase):
    def test_only_reviewed_fixes_on_both_architectures(self):
        for arch in ("aarch64", "x86_64"):
            doc = musl_vex.statement_document(inventory(arch), arch)
            self.assertEqual({s["vulnerability"]["name"] for s in doc["statements"]},
                             {"CVE-2026-40200", "CVE-2026-6042"})
            for statement in doc["statements"]:
                self.assertEqual(statement["status"], "fixed")
                self.assertIn(f"?arch={arch}&", statement["products"][0]["@id"])

    def test_reject_changed_or_ambiguous_evidence(self):
        for change in (
            lambda s: s["packages"][0].update(versionInfo="1.2.6-r100"),
            lambda s: s["packages"][0].update(externalRefs=[]),
            lambda s: s["packages"].extend(s["packages"]),
            lambda s: s["files"].clear(),
            lambda s: s["files"].extend(s["files"]),
            lambda s: s["files"][0]["checksums"][0].update(checksumValue="0" * 64),
            lambda s: s["files"][0].update(checksums=[]),
        ):
            sbom = inventory("x86_64")
            change(sbom)
            with self.assertRaises(ValueError):
                musl_vex.statement_document(sbom, "x86_64")
        with self.assertRaises(ValueError):
            musl_vex.statement_document(inventory("aarch64"), "x86_64")

    def test_missing_or_replaced_backport(self):
        with TemporaryDirectory() as d:
            directory = Path(d)
            (directory / "series").write_text("")
            with self.assertRaises(ValueError):
                musl_vex.verify_patches(directory)
            (directory / "series").write_text("CVE-2026-40200.patch\n")
            (directory / "CVE-2026-40200.patch").write_text("changed")
            with self.assertRaises(ValueError):
                musl_vex.verify_patches(directory)

    def test_musl_signing_requires_patch_evidence_even_with_legacy_digest(self):
        pins = load_sources(ROOT / "image/sources.json")
        with TemporaryDirectory() as d:
            source = Path(d) / "musl"
            source.mkdir()
            (source / "musl.tar").write_bytes(b"")
            (source / "musl.provenance").write_text(
                f"source_sha256={pins['musl']['sha256']}\naports_sha256={pins['alpine-aports']['sha256']}\n")
            (source / "SHA256SUMS").write_text("".join(
                f"{sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in source.iterdir()))
            with self.assertRaisesRegex(ValueError, "pinned patch series"):
                package_userspace.unpack_component("musl", Path(d), Path(d), pins)


if __name__ == "__main__":
    unittest.main()
