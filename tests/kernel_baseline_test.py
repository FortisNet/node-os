#!/usr/bin/env python3
"""Check the unchanged Alpine reference and the derived kernel."""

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

    def test_module_free_config_preserves_unrelated_baseline_drivers(self):
        baseline = enabled_features(KERNEL / "config.x86_64.baseline")
        current = enabled_features(KERNEL / "config.x86_64")
        # See docs/kernel.md for options Kconfig drops with modules,
        # initramfs or build debug information disabled.
        unavailable = set("""
            WIREGUARD CRYPTO_LIB_CHACHA20POLY1305 CRYPTO_LIB_CURVE25519
            CRYPTO_LIB_CURVE25519_GENERIC CRYPTO_LIB_CURVE25519_ARCH
            ACPI_TINY_POWER_BUTTON ARCH_HAS_EXECMEM_ROX ASM_MODVERSIONS
            BASIC_MODVERSIONS BLK_DEV_INITRD DEBUG_INFO DEBUG_INFO_BTF
            DEBUG_INFO_BTF_MODULES DEBUG_INFO_COMPRESSED_NONE DEBUG_INFO_DWARF5
            DECOMPRESS_BZIP2 DECOMPRESS_GZIP DECOMPRESS_LZ4 DECOMPRESS_LZMA
            DECOMPRESS_LZO DECOMPRESS_XZ DECOMPRESS_ZSTD FUNCTION_TRACE_ARGS GENKSYMS
            INITRAMFS_PRESERVE_MTIME MODULES MODULES_TREE_LOOKUP
            MODULE_COMPRESS MODULE_COMPRESS_ALL MODULE_COMPRESS_GZIP
            MODULE_DEBUGFS MODULE_SIG MODULE_SIG_ALL MODULE_SIG_FORMAT
            MODULE_SIG_KEY_TYPE_RSA MODULE_SIG_SHA256 MODULE_UNLOAD
            MODULE_UNLOAD_TAINT_TRACKING MODVERSIONS RD_BZIP2 RD_GZIP RD_LZ4
            PAHOLE_HAS_LANG_EXCLUDE PAHOLE_HAS_SPLIT_BTF PROBE_EVENTS_BTF_ARGS
            RD_LZMA RD_LZO RD_XZ RD_ZSTD STRICT_MODULE_RWX USB_KBD USB_MOUSE
        """.split())
        lost = {name for name in baseline.keys() - current.keys() if not name.startswith("CONFIG_CC_")}
        audio = {name for name in baseline if name == "CONFIG_SND" or name.startswith("CONFIG_SND_")}
        audio.update({"CONFIG_SOUND", "CONFIG_AC97_BUS", "CONFIG_ACPI_NHLT", "CONFIG_REGMAP"})
        self.assertEqual(lost, {"CONFIG_" + name for name in unavailable} | audio)
        self.assertNotIn("m", current.values())
        self.assertEqual(current["CONFIG_ACPI_BUTTON"], "y")
        self.assertEqual(current["CONFIG_USB_HID"], "y")


if __name__ == "__main__":
    unittest.main()
