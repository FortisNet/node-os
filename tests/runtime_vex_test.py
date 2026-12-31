"""A stale inventory must never inherit the release security assessment."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import runtime_vex as vex
from musl_vex_test import inventory


def fixture(arch):
    sbom = inventory(arch)
    for path, digest in vex.reviewed_files(arch).items():
        sbom['files'].append({'fileName': path, 'checksums': [{'algorithm': 'SHA256', 'checksumValue': digest}]})
    for origin, (version, packages) in vex.ORIGINS.items():
        for name in packages:
            purl = f'pkg:apk/fortis-node-os/{name}@{version}?arch={arch}&distro=fortis-node-os'
            if origin != name:
                purl += '&upstream=' + origin
            sbom['packages'].append({'name': name, 'versionInfo': version,
                                     'externalRefs': [{'referenceType': 'purl', 'referenceLocator': purl}]})
    return sbom


class RuntimeEvidence(unittest.TestCase):
    def test_scope(self):
        for arch in ('aarch64', 'x86_64'):
            rows = vex.statement_document(fixture(arch), arch)['statements']
            self.assertEqual(len(rows), 12)
            self.assertEqual(sum(r['status'] == 'not_affected' for r in rows), 4)
            for row in rows:
                if row['vulnerability']['name'] == 'CVE-2026-157324':
                    self.assertEqual(row['justification'], 'vulnerable_code_not_present')
                else:
                    self.assertEqual(row['status'], 'fixed')

    def test_changed_bytes_and_incomplete_or_ambiguous_inventories(self):
        for arch in ('aarch64', 'x86_64'):
            for change in (
                lambda s: s['packages'].pop(),
                lambda s: s['packages'].append(s['packages'][-1]),
                lambda s: s['packages'][1].update(versionInfo='1.37.0_p1-r100'),
                lambda s: s['packages'][-1].update(externalRefs=[]),
                lambda s: s['files'].pop(),
                lambda s: s['files'].append(s['files'][1]),
                lambda s: s['files'][1]['checksums'][0].update(checksumValue='0' * 64),
                lambda s: s['files'][-2]['checksums'][0].update(checksumValue='0' * 64),
            ):
                data = fixture(arch)
                change(data)
                with self.assertRaises(ValueError):
                    vex.statement_document(data, arch)


if __name__ == '__main__':
    unittest.main()
