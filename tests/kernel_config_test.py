#!/usr/bin/env python3
"""Exercise the kernel config checker offline against fixtures and the real config."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.kernel_config import KERNEL_DIR, check_config, parse_config, parse_reasons


class KernelConfigTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.config = self.root / "config"
        self.write("hardware.why", "CONFIG_STORAGE\tRoot disk driver\n")
        self.write("required.why", "CONFIG_RUNTIME\tMounts work disks\n")
        self.write("forbidden.why", "CONFIG_EARLY\tRoot mounts directly\n")

    def write(self, name, value):
        path = self.root / name
        path.write_text(value, encoding="utf-8")
        return path

    def test_kconfig_values(self):
        path = self.write("config", '# Generated\nCONFIG_X=y\nCONFIG_Y=m\nCONFIG_TEXT="a # b"\n'
                          'CONFIG_INT=123\nCONFIG_HEX=0x42\n# CONFIG_Z is not set\n')
        self.assertEqual(parse_config(path), {
            "CONFIG_X": "y", "CONFIG_Y": "m", "CONFIG_TEXT": '"a # b"',
            "CONFIG_INT": "123", "CONFIG_HEX": "0x42", "CONFIG_Z": "n",
        })

    def test_rejects_invalid_or_duplicate_config(self):
        for text in ("CONFIG_RUNTIME yes", "CONFIG_RUNTIME=anything", "# CONFIG_RUNTIME missing",
                     "CONFIG_RUNTIME=y\n# CONFIG_RUNTIME is not set"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_config(self.write("config", text))

    def test_positive_requirements_need_built_in_options(self):
        for value in ("", "CONFIG_RUNTIME=m\n", "# CONFIG_RUNTIME is not set\n"):
            with self.subTest(value=value):
                self.write("config", "CONFIG_STORAGE=y\n" + value)
                errors = check_config(self.config, self.root)
                self.assertEqual(len(errors), 1)
                self.assertRegex(errors[0], "required.why: CONFIG_RUNTIME.*Mounts work disks")

    def test_forbidden_option_cannot_be_set(self):
        for value in ("y", "m"):
            with self.subTest(value=value):
                self.write("config", f"CONFIG_STORAGE=y\nCONFIG_RUNTIME=y\nCONFIG_EARLY={value}\n")
                errors = check_config(self.config, self.root)
                self.assertEqual(len(errors), 1)
                self.assertRegex(errors[0], "forbidden.why: CONFIG_EARLY.*Root mounts directly")

    def test_invalid_reason_or_conflicting_rules_fail(self):
        for reason in ("CONFIG_EARLY\t ", "EARLY\tReason", "CONFIG_EARLY Reason"):
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                parse_reasons(self.write("forbidden.why", reason))
        self.write("config", "CONFIG_STORAGE=y\nCONFIG_RUNTIME=y\n")
        for option in ("CONFIG_RUNTIME", "CONFIG_STORAGE"):
            self.write("forbidden.why", f"{option}\tConflicting reason")
            with self.assertRaisesRegex(ValueError, option):
                check_config(self.config, self.root)

    def test_userspace_tunnel_support(self):
        config = parse_config(KERNEL_DIR / "config.x86_64")
        self.assertEqual(config["CONFIG_WIREGUARD"], "n")
        for option in ("INET", "IPV6", "NET_NS", "TUN", "NET_UDP_TUNNEL"):
            self.assertEqual(config["CONFIG_" + option], "y", option)

    def test_tcp_accelerator_needs_bbr_and_its_rules(self):
        config = parse_config(KERNEL_DIR / "config.x86_64")
        required = parse_reasons(KERNEL_DIR / "required.why")
        for option in ("TCP_CONG_BBR", "NFT_TPROXY", "NFT_SOCKET", "NFT_CONNLIMIT", "IP_MULTIPLE_TABLES"):
            with self.subTest(option=option):
                self.assertEqual(config["CONFIG_" + option], "y")
                self.assertIn("CONFIG_" + option, required)

    def test_firewall_has_the_accelerator_chains(self):
        base = (KERNEL_DIR.parent / "files/nftables.nft").read_text(encoding="utf-8")
        for name in ("set vpn_accelerated {", "chain vpn_divert {", "chain vpn_accelerator_in {}",
                     "chain vpn_accelerator_out {}", "jump vpn_accelerator_out"):
            self.assertEqual(base.count(name), 1, name)
        # Its packets are accepted before everything else from a tunnel is dropped.
        self.assertLess(base.index('iifname "fwpoint*" jump vpn_accelerator_in'), base.index('iifname "fwpoint*" drop'))

    def test_committed_config_satisfies_all_reason_files(self):
        self.assertEqual(check_config(KERNEL_DIR / "config.x86_64", KERNEL_DIR), [])


if __name__ == "__main__":
    unittest.main()
