#!/usr/bin/env python3
"""Check the original Alpine config and the derived pre-trimming kernel."""

import hashlib
from pathlib import Path
import unittest


KERNEL = Path(__file__).resolve().parents[1] / "image/kernel"


def enabled_features(path):
    return {
        name: value
        for line in path.read_text().splitlines() if line.startswith("CONFIG_")
        for name, value in [line.split("=", 1)]
        if value in ("y", "m")
    }


class KernelBaselineTest(unittest.TestCase):
    def test_baseline_bytes_match_recorded_hash(self):
        expected, name = (KERNEL / "config.x86_64.baseline.sha256").read_text().split()
        self.assertEqual(name, "config.x86_64.baseline")
        self.assertEqual(hashlib.sha256((KERNEL / name).read_bytes()).hexdigest(), expected)

    def test_baseline_features_are_preserved_in_first_build(self):
        baseline = enabled_features(KERNEL / "config.x86_64.baseline")
        current = enabled_features(KERNEL / "config.x86_64")
        # Upstream and compiler probes can disappear with a different
        # toolchain. Automatic signing is off for the reproducible trial.
        changed = {
            name for name, value in baseline.items()
            if current.get(name) != value and not name.startswith("CONFIG_CC_")
        }
        self.assertEqual(changed, {"CONFIG_MODULE_SIG_ALL"})

    def test_module_verification_remains_available_without_a_build_key(self):
        config = (KERNEL / "config.x86_64").read_text().splitlines()
        self.assertIn("CONFIG_MODULES=y", config)
        self.assertIn("CONFIG_MODULE_SIG=y", config)
        self.assertIn('# CONFIG_MODULE_SIG_ALL is not set', config)
        self.assertIn('CONFIG_MODULE_SIG_KEY=""', config)


if __name__ == "__main__":
    unittest.main()
