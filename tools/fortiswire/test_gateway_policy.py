import unittest

from gateway_policy import render


class ExitPolicyTests(unittest.TestCase):
    def test_limits_and_lease_mapping(self):
        rules = render("exit 10.0.0.1" + " 10.0.0.2" * 32, "eth0")
        self.assertEqual(rules.count("masquerade"), 32)
        self.assertIn('iifname "fwpoint0" oifname "eth0" ip saddr 192.0.2.1 ', rules)
        self.assertIn('iifname "fwpoint1" oifname "eth0" ip saddr 192.0.2.3 ', rules)
        self.assertIn('iifname "fwpoint31" oifname "eth0" ip saddr 192.0.2.33 ', rules)
        self.assertIn("udp dport 41233 accept", rules)
        self.assertNotIn("dport != 53", rules)
        self.assertLess(rules.index("169.254.0.0/16"), rules.index("udp dport 53"))

    def test_invalid_config(self):
        for args in ("private 10.0.0.1 10.0.0.2", "exit 10.0.0.1", "exit 10.0.0.1 10.0.0.1",
                     "exit 10.0.0.1" + " 10.0.0.2" * 33, "exit 10.0.0.1 192.0.2.2"):
            with self.assertRaises(ValueError):
                render(args, "eth0")
        for name in ("lo", "fwpoint1", 'eth0" accept', "eth*"):
            with self.assertRaises(ValueError):
                render("exit 10.0.0.1 10.0.0.2", name)

    def test_public_transport_is_explicit(self):
        rules = render("exit 10.0.0.1 10.0.0.2", "eth0", True)
        for protocol in ("tcp", "udp"):
            self.assertIn(f"{protocol} dport != 53", rules)
            self.assertIn(f"ip daddr 1.1.1.1 {protocol} dport 53", rules)


if __name__ == "__main__":
    unittest.main()
