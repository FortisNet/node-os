#!/usr/bin/env python3
"""Check pull-request image selection and the reusable kernel inputs."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import ci_build
from fortiswire import vendor


class BuildPlanTest(unittest.TestCase):
    def test_documentation_and_tests_use_orchestrator_checks(self):
        self.assertFalse(ci_build.needs_pr_images([
            b'docs/operator guide.md', b'tests/native_update_test.py', b'CHANGELOG.md',
        ]))
        self.assertFalse(ci_build.needs_pr_images([]))

    def test_runtime_packaging_and_unknown_paths_require_image_checks(self):
        for path in (b'orchestrator/first_boot.cpp', b'image/node-release.conf', b'image/test-boot.sh',
                     b'.github/workflows/build.yml', b'assets/page.html', b'unclassified'):
            with self.subTest(path=path):
                self.assertTrue(ci_build.needs_pr_images([b'docs/releasing.md', path]))

    def test_pr_plan_compares_the_merge_with_its_first_parent(self):
        merge = subprocess.CompletedProcess([], 0)
        changed = b'docs/a b\n.md\0tests/example_test.py\0'
        with (patch.object(ci_build.subprocess, 'run', return_value=merge),
              patch.object(ci_build.subprocess, 'check_output', return_value=changed) as diff):
            self.assertFalse(ci_build.pr_images())
            diff.assert_called_once_with(
                ['git', 'diff', '--name-only', '--no-renames', '-z', 'HEAD^1', 'HEAD', '--'],
                cwd=ci_build.ROOT,
            )

    def test_unknown_checkout_shape_requires_image_checks(self):
        with (patch.object(ci_build.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1)),
              patch.object(ci_build.subprocess, 'check_output') as diff):
            self.assertTrue(ci_build.pr_images())
            diff.assert_not_called()


class VerifiedKernelTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for filename in (*ci_build.KERNEL_RECIPES, 'image/sources.json'):
            target = self.root / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ci_build.ROOT / filename, target)
        self.inventory = self.root / 'packages'
        self.inventory.write_bytes(b'gcc\t13\tarm64\nmake\t4\tarm64\n')
        self.output = self.root / 'artifacts'
        self.output.mkdir()
        (self.output / 'bzImage').write_bytes(b'fixture kernel')
        (self.output / 'kernel.release').write_text('6.18.66-fortis\n')
        config = ci_build.digest(self.root / 'image/kernel/config.x86_64')
        (self.output / 'kernel.provenance').write_text(
            f'toolchain=sha256:{"a" * 64}\nsource_sha256={ci_build.kernel_source(self.root)}\nconfig_sha256={config}\nfortiswire_sha256={ci_build.fortiswire_digest(self.root)}\n',
        )
        self.write_checksums()

    def write_checksums(self):
        (self.output / 'SHA256SUMS').write_text(''.join(
            f'{hashlib.sha256((self.output / name).read_bytes()).hexdigest()}  {name}\n'
            for name in ci_build.KERNEL_FILES
        ))

    def test_driver_source_pin(self):
        revision = vendor.verify(self.root)
        self.assertRegex(revision, r'^[0-9a-f]{40}$')
        with self.assertRaisesRegex(ValueError, 'full FortisWire commit'):
            vendor.snapshot(self.root, 'main')
        directory = self.root / 'image/kernel/fortiswire'
        sources = {name: (directory/name).read_bytes() for name in ci_build.FORTISWIRE}
        sources['driver.c'] += b' '
        with patch.object(vendor, 'snapshot', return_value=sources):
            with self.assertRaisesRegex(ValueError, 'driver.c differs'):
                vendor.verify(self.root, self.root)
            vendor.update(self.root, self.root, 'a' * 40)
            self.assertEqual(vendor.verify(self.root), 'a' * 40)
        shutil.copyfile(ci_build.ROOT / 'image/kernel/fortiswire/driver.c', directory/'driver.c')
        (directory/'source.lock').write_text('invalid')
        with self.assertRaisesRegex(ValueError, 'source pin'):
            vendor.verify(self.root)
        with self.assertRaisesRegex(ValueError, 'source pin'):
            ci_build.verify_kernel(self.root, self.output)

    def test_driver_inputs_are_part_of_provenance_and_cache(self):
        for filename in ci_build.FORTISWIRE:
            with self.subTest(filename=filename):
                source = self.root / 'image/kernel/fortiswire' / filename
                current = source.read_bytes()
                key = ci_build.kernel_key(self.root, self.inventory)
                source.write_bytes(current + b' ')
                with self.assertRaisesRegex(ValueError, 'source.lock'):
                    vendor.verify(self.root)
                self.assertNotEqual(ci_build.kernel_key(self.root, self.inventory), key)
                with self.assertRaisesRegex(ValueError, 'provenance'):
                    ci_build.verify_kernel(self.root, self.output)
                source.write_bytes(current)

    def test_offline_baseline_requires_both_matching_inputs_and_manifest(self):
        inputs = [ci_build.kernel_source(self.root),
                  *[ci_build.digest(self.root / name) for name in ci_build.KERNEL_RECIPES]]
        import json
        expected = hashlib.sha256(json.dumps(inputs).encode()).hexdigest()
        with patch.object(ci_build, 'BASELINE_INPUTS', expected):
            self.assertEqual(ci_build.baseline_key(self.root), ci_build.BASELINE_KEY)
            with self.assertRaisesRegex(ValueError, 'baseline'):
                ci_build.verify_kernel(self.root, self.output, baseline=True)
            (self.root / 'image/kernel/compile-x86.sh').write_text('different')
            with self.assertRaisesRegex(ValueError, 'inputs'):
                ci_build.baseline_key(self.root)

    def test_key_ignores_package_order_but_changes_with_packages_and_recipes(self):
        baseline = ci_build.kernel_key(self.root, self.inventory)
        self.inventory.write_bytes(b'make\t4\tarm64\ngcc\t13\tarm64\n')
        self.assertEqual(ci_build.kernel_key(self.root, self.inventory), baseline)
        self.inventory.write_bytes(b'gcc\t14\tarm64\nmake\t4\tarm64\n')
        updated = ci_build.kernel_key(self.root, self.inventory)
        self.assertNotEqual(updated, baseline)
        (self.root / 'image/kernel/compile-x86.sh').write_text('# changed recipe\n')
        self.assertNotEqual(ci_build.kernel_key(self.root, self.inventory), updated)

    def test_verify_rejects_modified_kernel_and_changed_config(self):
        self.assertEqual(ci_build.verify_kernel(self.root, self.output), '6.18.66-fortis')
        (self.output / 'bzImage').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'checksums'):
            ci_build.verify_kernel(self.root, self.output)
        self.write_checksums()
        (self.root / 'image/kernel/config.x86_64').write_text('# changed config\n')
        with self.assertRaisesRegex(ValueError, 'provenance'):
            ci_build.verify_kernel(self.root, self.output)

    def test_verify_rejects_symlink_and_additional_file(self):
        (self.output / 'unexpected').touch()
        with self.assertRaisesRegex(ValueError, 'layout'):
            ci_build.verify_kernel(self.root, self.output)
        (self.output / 'unexpected').unlink()
        (self.output / 'bzImage').unlink()
        (self.output / 'bzImage').symlink_to(self.inventory)
        with self.assertRaisesRegex(ValueError, 'layout'):
            ci_build.verify_kernel(self.root, self.output)


if __name__ == '__main__':
    unittest.main()
