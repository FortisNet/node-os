import unittest

from gateway_policy import render


class ExitPolicyTests(unittest.TestCase):
    def test_paid_mode_preserves_packet_policy(self):
        suffix = " 10.0.0.1 roam 10.0.0.2"
        self.assertEqual(render("paid-exit" + suffix, "eth0"), render("exit" + suffix, "eth0"))
        self.assertEqual(render("token-exit" + suffix, "eth0"), render("exit" + suffix, "eth0"))
        with self.assertRaises(ValueError):
            render("paid-private" + suffix, "eth0")

    def test_limits_and_lease_mapping(self):
        rules = render("exit 10.0.0.1" + " 10.0.0.2" * 32, "eth0")
        self.assertEqual(rules.count("masquerade"), 32)
        self.assertIn('iifname "fwpoint0" oifname "eth0" ip saddr 192.0.2.1 ', rules)
        self.assertIn('iifname "fwpoint1" oifname "eth0" ip saddr 192.0.2.3 ', rules)
        self.assertIn('iifname "fwpoint31" oifname "eth0" ip saddr 192.0.2.33 ', rules)
        self.assertIn("udp dport 41233 accept", rules)
        self.assertNotIn("dport != 53", rules)
        self.assertLess(rules.index("169.254.0.0/16"), rules.index("udp dport 53"))

    def test_alternate_paths_stay_on_one_slot(self):
        rules = render("exit 10.0.0.1 10.0.0.2,10.0.0.3 10.0.0.2", "eth0")
        self.assertIn("ip saddr { 10.0.0.2, 10.0.0.3 } ip daddr 10.0.0.1 udp dport 41202 accept", rules)
        self.assertIn("ip saddr 10.0.0.2 ip daddr 10.0.0.1 udp dport 41203 accept", rules)
        self.assertEqual(rules.count("masquerade"), 2)
        self.assertNotIn("41204", rules)

    def test_reject_ambiguous_or_overbroad_sources(self):
        for suffix in ("", "10.0.0.2", "10.0.0.1", "*", "10.0.0.0/8", "192.0.2.1",
                       "10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                render("exit 10.0.0.1 10.0.0.2," + suffix, "eth0")

    def test_roaming_only_on_explicit_slot(self):
        rules = render("exit 10.0.0.1 roam 10.0.0.2", "eth0")
        admissions = [line for line in rules.splitlines() if "udp dport 412" in line]
        self.assertEqual(len(admissions), 2)
        self.assertIn('iifname "eth0" ip daddr 10.0.0.1 udp dport 41202 ip saddr !=', admissions[0])
        self.assertIn("169.254.0.0/16", admissions[0])
        self.assertIn("ct state new limit rate 40/second burst 16 packets", admissions[0])
        self.assertIn("ip saddr 10.0.0.2 ip daddr 10.0.0.1 udp dport 41203 accept", admissions[1])
        self.assertEqual(rules.count("masquerade"), 2)
        for invalid in ("roam,10.0.0.2", "10.0.0.2,roam", "*", "ROAM", "roam,", "0.0.0.0/0"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                render(f"exit 10.0.0.1 {invalid}", "eth0")

    def test_invalid_config(self):
        for args in ("private 10.0.0.1 10.0.0.2", "exit 10.0.0.1", "exit 10.0.0.1 10.0.0.1",
                     "exit 10.0.0.1" + " 10.0.0.2" * 33, "exit 10.0.0.1 192.0.2.2"):
            with self.assertRaises(ValueError):
                render(args, "eth0")
        for name in ("lo", "fwpoint1", 'eth0" accept', "eth*"):
            with self.assertRaises(ValueError):
                render("exit 10.0.0.1 10.0.0.2", name)

    def test_both_profiles_support_dns_fallback_only_to_the_pinned_resolver(self):
        for public in (False, True):
            rules = render("exit 10.0.0.1 roam", "eth0", public)
            for protocol in ("tcp", "udp"):
                self.assertEqual(rules.count(f"{protocol} dport 53 "), 1)
                self.assertIn(f"ip daddr 1.1.1.1 {protocol} dport 53 ", rules)
            self.assertEqual("udp dport != 53" in rules, public)

    def test_public_transport_is_explicit(self):
        rules = render("exit 10.0.0.1 10.0.0.2", "eth0", True)
        for protocol in ("tcp", "udp"):
            self.assertIn(f"{protocol} dport != 53", rules)
            self.assertIn(f"ip daddr 1.1.1.1 {protocol} dport 53", rules)


if __name__ == "__main__":
    unittest.main()
