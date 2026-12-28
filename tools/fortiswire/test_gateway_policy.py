import ipaddress
from pathlib import Path
import re
import unittest

import gateway_policy
from gateway_policy import render

BASE = Path(__file__).resolve().parents[2] / "image/files/nftables.nft"
LAB_V6 = Path(__file__).resolve().parent / "v6-backend.sh"
RESOLVER = "1.1.1.1"
PUBLIC = "93.184.216.34"
RESERVED = ("0.0.0.1", "10.0.0.1", "10.255.255.254", "100.64.0.1", "100.127.255.254", "127.0.0.1",
            "169.254.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.254", "192.0.0.1", "192.0.2.2",
            "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
            "239.255.255.250", "240.0.0.1", "255.255.255.255")


def lease(slot):
    return f"192.0.2.{1 if slot == 0 else slot + 2}"


def tokens(text):
    """Split one rule body, keeping a quoted name or a braced set as one token."""
    found = re.findall(r'"[^"]*"|\{[^}]*\}|\S+', text)
    assert " ".join(found) == " ".join(text.split()), text
    return found


def members(value):
    return [item.strip() for item in value.strip("{} ").split(",")]


def parse(text):
    """Model the rendered text. An unknown statement or match fails the test,
    so a new kind of rule must be added here and reviewed for leaks."""
    chains = {"input_head": [], "input": [], "forward": [], "nat": []}
    for line in text.splitlines():
        if re.fullmatch(r"add counter inet fortis [a-z_]+|add table ip fw_exit", line):
            continue
        if line == "add chain ip fw_exit post { type nat hook postrouting priority srcnat; policy accept; }":
            continue
        for prefix, chain in (("insert rule inet fortis input ", "input_head"),
                              ("add rule inet fortis input ", "input"),
                              ("add rule inet fortis forward ", "forward"),
                              ("add rule ip fw_exit post ", "nat")):
            if line.startswith(prefix):
                break
        else:
            raise AssertionError(f"unexpected statement: {line}")
        todo = tokens(line[len(prefix):])
        rule = {"text": line, "match": [], "verdict": None, "limited": False}
        while todo:
            word = todo.pop(0)
            if word in ("accept", "drop", "masquerade"):
                assert not todo, line
                rule["verdict"] = word
            elif word in ("iifname", "oifname"):
                rule["match"].append((word, False, todo.pop(0).strip('"')))
            elif word in ("ip", "udp", "tcp"):
                field = todo.pop(0)
                assert field in (("saddr", "daddr") if word == "ip" else ("dport",)), line
                negate = todo[0] == "!="
                if negate:
                    todo.pop(0)
                values = members(todo.pop(0))
                if word == "ip":
                    values = [ipaddress.IPv4Network(value) for value in values]
                else:
                    values = [int(value) for value in values]
                rule["match"].append((f"{word} {field}", negate, values))
            elif word == "ct":
                assert todo.pop(0) == "state", line
                rule["match"].append(("state", False, todo.pop(0).split(",")))
            elif word == "limit":
                assert re.fullmatch(r"rate \d+/second burst \d+ packets", " ".join(todo[:5])), line
                del todo[:5]
                rule["limited"] = True
            elif word == "counter":
                if todo and todo[0] == "name":
                    del todo[:2]
            else:
                raise AssertionError(f"unexpected match {word!r}: {line}")
        assert rule["verdict"], line
        chains[chain].append(rule)
    return chains


def matches(rule, packet):
    for key, negate, wanted in rule["match"]:
        if key in ("iifname", "oifname"):
            name = packet["iif" if key == "iifname" else "oif"] or ""
            hit = name.startswith(wanted[:-1]) if wanted.endswith("*") else name == wanted
        elif key.startswith("ip "):
            # In an inet table an ip match never applies to an IPv6 packet.
            if packet["family"] != 4:
                return False
            addr = ipaddress.IPv4Address(packet[key[3:]])
            hit = any(addr in net for net in wanted)
        elif key == "state":
            hit = packet["state"] in wanted
        else:
            if packet["proto"] != key.split()[0]:
                return False
            hit = packet["dport"] in wanted
        if hit == negate:
            return False
    return True


def verdict(rules, packet):
    """First terminal rule wins. The base chains end in policy drop."""
    for rule in rules:
        if matches(rule, packet):
            return rule["verdict"]
    return "drop"


def packet(iif, oif, saddr, daddr, proto="tcp", dport=443, state="new", family=4):
    return {"iif": iif, "oif": oif, "saddr": saddr, "daddr": daddr, "proto": proto,
            "dport": dport, "state": state, "family": family}


def out(slot, daddr, proto="tcp", dport=443, **extra):
    return packet(f"fwpoint{slot}", "eth0", lease(slot), daddr, proto, dport, **extra)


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


class LeakSafetyTests(unittest.TestCase):
    CONFIG = "exit 10.0.0.1 roam 10.0.0.2 10.0.0.3,10.0.0.4"
    SLOTS = 3

    def policies(self):
        for public in (False, True):
            yield public, parse(render(self.CONFIG, "eth0", public))

    def test_base_forward_chain_drops_both_families_by_default(self):
        base = BASE.read_text()
        # The second table supplies an empty IPv4 postrouting hook. It
        # must never admit, forward or translate packets at boot.
        self.assertEqual(re.findall(r"^table (\S+) (\S+) \{", base, re.M),
                         [("inet", "fortis"), ("ip", "fortis_vpn")])
        self.assertRegex(base, r"table ip fortis_vpn \{\s*chain post \{\s*"
                         r"type nat hook postrouting priority srcnat; policy accept;\s*\}\s*\}\s*$")
        for name in ("vpn_listen", "vpn_forward", "vpn_egress"):
            self.assertIn(f"chain {name} {{}}", base)
        self.assertNotIn("masquerade", base)
        self.assertLess(base.index('iifname "fwpoint*" drop'), base.index('ct state established,related accept'))
        self.assertRegex(base, r"chain forward \{\n\s*type filter hook forward priority filter; policy drop;\n\s*\}")
        self.assertRegex(base, r"chain input \{\n\s*type filter hook input priority filter; policy drop;")

    def test_forwarded_ipv6_is_dropped_by_default(self):
        for public in (False, True):
            text = render(self.CONFIG, "eth0", public)
            for word in ("ip6", "nfproto", "ipv6", "icmpv6", "l4proto"):
                self.assertNotIn(word, text)
            chains = parse(text)
            # Every forwarding and translation rule is bound to IPv4, so none
            # accepts IPv6 and none shadows a later, explicit IPv6 grant.
            for rule in chains["forward"] + chains["nat"]:
                self.assertTrue(any(key.startswith("ip ") for key, _, _ in rule["match"]), rule["text"])
            for slot in range(self.SLOTS):
                tun = f"fwpoint{slot}"
                for proto, port in (("udp", 53), ("tcp", 53), ("tcp", 443), ("udp", 443), ("tcp", 853)):
                    for daddr in ("2606:4700:4700::1111", "fd00::1", "fe80::1", "ff02::1", "::1"):
                        going = packet(tun, "eth0", "fd46:5700:1::1", daddr, proto, port, family=6)
                        self.assertEqual(verdict(chains["forward"], going), "drop")
                        back = packet("eth0", tun, daddr, "fd46:5700:1::1", proto, port, "established", 6)
                        self.assertEqual(verdict(chains["forward"], back), "drop")
                        across = packet(tun, "fwpoint1", "fd46:5700:1::1", daddr, proto, port, family=6)
                        self.assertEqual(verdict(chains["forward"], across), "drop")

    def test_lab_ipv6_grants_are_the_only_ipv6_accepts(self):
        grants = [line for line in LAB_V6.read_text().splitlines() if line.startswith("add rule ")]
        self.assertEqual(len(grants), 3)
        for line in grants:
            self.assertIn("inet fortis forward", line)
            self.assertIn('ifname "fwpoint0" ip6 ', line)
            self.assertIn("fd46:5700:1::1", line)
            self.assertIn("2606:4700:4700::1111", line)

    def test_tunnel_cannot_reach_the_gateway_itself(self):
        for public, chains in self.policies():
            head = chains["input_head"]
            self.assertEqual([rule["text"] for rule in head], ['insert rule inet fortis input iifname "fwpoint*" drop'])
            effective = head + chains["input"]
            for slot in (0, 1, 2, 31):
                for family, saddr, daddr in ((4, lease(slot), "10.0.0.1"), (4, lease(slot), "192.0.2.2"),
                                             (4, "10.0.0.2", "10.0.0.1"), (6, "fd46:5700:1::1", "fd46:5700:1::2")):
                    for proto, port in (("tcp", 22), ("tcp", 80), ("tcp", 443), ("udp", 53), ("tcp", 53),
                                        ("tcp", 8080), ("udp", 41202), ("udp", 41203), ("udp", 41204)):
                        for state in ("new", "established"):
                            local = packet(f"fwpoint{slot}", None, saddr, daddr, proto, port, state, family)
                            self.assertEqual(verdict(effective, local), "drop", local)

    def test_dns_only_to_the_pinned_resolver_on_both_transports(self):
        for public, chains in self.policies():
            port53 = [rule for rule in chains["forward"] if ("udp dport", False, [53]) in rule["match"]
                      or ("tcp dport", False, [53]) in rule["match"]]
            self.assertEqual(len(port53), 2 * self.SLOTS)
            for rule in port53:
                self.assertIn(("ip daddr", False, [ipaddress.IPv4Network(RESOLVER)]), rule["match"])
            for slot in range(self.SLOTS):
                for proto in ("udp", "tcp"):
                    self.assertEqual(verdict(chains["forward"], out(slot, RESOLVER, proto, 53)), "accept")
                    for other in ("1.0.0.1", "8.8.8.8", "9.9.9.9", "208.67.222.222", PUBLIC, *RESERVED):
                        self.assertEqual(verdict(chains["forward"], out(slot, other, proto, 53)), "drop",
                                         (public, slot, proto, other))

    def test_dns_over_tls_follows_the_profile(self):
        # The web profile forwards only TCP 80 and 443 besides pinned DNS, so
        # DoT and DoQ are closed. The internet profile opens every public port
        # except 53, which includes 853. DNS over HTTPS on 443 passes in both.
        for public, chains in self.policies():
            wanted = "accept" if public else "drop"
            for slot in range(self.SLOTS):
                for daddr in (RESOLVER, "8.8.8.8"):
                    for proto in ("tcp", "udp"):
                        self.assertEqual(verdict(chains["forward"], out(slot, daddr, proto, 853)), wanted)
                    self.assertEqual(verdict(chains["forward"], out(slot, daddr, "tcp", 443)), "accept")
                    self.assertEqual(verdict(chains["forward"], out(slot, daddr, "udp", 443)), wanted)

    def test_reserved_destinations_are_never_forwarded(self):
        denied = [ipaddress.IPv4Network(item) for item in gateway_policy.DENY.split(",")]
        for need in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                     "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "192.0.2.0/24", "0.0.0.0/8"):
            net = ipaddress.IPv4Network(need)
            self.assertTrue(any(net.subnet_of(item) for item in denied), need)
        self.assertFalse(any(ipaddress.IPv4Address(RESOLVER) in item for item in denied))
        for public, chains in self.policies():
            first = chains["forward"][0]
            self.assertEqual(first["verdict"], "drop")
            self.assertEqual(first["match"], [("iifname", False, "fwpoint*"), ("ip daddr", False, denied)])
            for slot in range(self.SLOTS):
                for daddr in RESERVED:
                    for proto in ("tcp", "udp"):
                        for port in (22, 53, 80, 443, 853, 8080, 41202):
                            self.assertEqual(verdict(chains["forward"], out(slot, daddr, proto, port)), "drop",
                                             (public, slot, daddr, proto, port))

    def test_slots_are_isolated_from_each_other(self):
        for public, chains in self.policies():
            forward = chains["forward"]
            for a in range(self.SLOTS):
                self.assertEqual(verdict(forward, out(a, PUBLIC)), "accept")
                for b in range(self.SLOTS):
                    if a == b:
                        continue
                    for proto, port in (("tcp", 443), ("udp", 53), ("tcp", 80), ("udp", 4500)):
                        direct = packet(f"fwpoint{a}", f"fwpoint{b}", lease(a), lease(b), proto, port)
                        self.assertEqual(verdict(forward, direct), "drop")
                        hairpin = packet(f"fwpoint{a}", f"fwpoint{b}", lease(a), PUBLIC, proto, port)
                        self.assertEqual(verdict(forward, hairpin), "drop")
                    # A slot cannot send with another slot's lease.
                    spoofed = packet(f"fwpoint{a}", "eth0", lease(b), PUBLIC)
                    self.assertEqual(verdict(forward, spoofed), "drop")
                    stray = packet("eth0", f"fwpoint{a}", PUBLIC, lease(b), state="established")
                    self.assertEqual(verdict(forward, stray), "drop")
                self.assertEqual(verdict(forward, packet(f"fwpoint{a}", "eth0", "10.0.0.9", PUBLIC)), "drop")
                reply = packet("eth0", f"fwpoint{a}", PUBLIC, lease(a), state="established")
                self.assertEqual(verdict(forward, reply), "accept")
                for state in ("new", "related", "invalid"):
                    unsolicited = packet("eth0", f"fwpoint{a}", PUBLIC, lease(a), state=state)
                    self.assertEqual(verdict(forward, unsolicited), "drop")

    def test_every_forward_accept_is_bound_to_a_tunnel(self):
        for public in (False, True):
            chains = parse(render("exit 10.0.0.1" + " roam 10.0.0.2" * 16, "eth0", public))
            accepts = [rule for rule in chains["forward"] if rule["verdict"] == "accept"]
            self.assertEqual(len(accepts), 32 * (5 if public else 4))
            for rule in accepts:
                match = {key: (negate, value) for key, negate, value in rule["match"]}
                self.assertEqual(len(match), len(rule["match"]), rule["text"])
                names = {match["iifname"][1], match["oifname"][1]}
                tun = (names - {"eth0"}).pop()
                self.assertRegex(tun, r"^fwpoint([0-9]|[12][0-9]|3[01])$")
                self.assertEqual(names, {"eth0", tun})
                own = (False, [ipaddress.IPv4Network(lease(int(tun[7:])))])
                if match["iifname"][1] == "eth0":
                    self.assertEqual(match["ip daddr"], own)
                    self.assertEqual(match["state"], (False, ["established"]))
                else:
                    self.assertEqual(match["ip saddr"], own)
                    self.assertTrue({"tcp dport", "udp dport"} & set(match), rule["text"])
            for rule in chains["nat"]:
                self.assertEqual(rule["verdict"], "masquerade")
                self.assertEqual([key for key, _, _ in rule["match"]], ["iifname", "oifname", "ip saddr"])
                tun = rule["match"][0][2]
                self.assertEqual(rule["match"][1:], [("oifname", False, "eth0"),
                                                     ("ip saddr", False, [ipaddress.IPv4Network(lease(int(tun[7:])))])])
            self.assertEqual(len(chains["nat"]), 32)
            # Only the tunnel deny rules drop. Nothing else is terminal.
            drops = [rule["text"] for rule in chains["forward"] + chains["input_head"] if rule["verdict"] == "drop"]
            self.assertEqual(len(drops), 2)
            self.assertTrue(all(rule["verdict"] == "accept" for rule in chains["input"]))

    def test_fixed_slot_admits_only_its_listed_sources(self):
        four = "10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5"
        chains = parse(render(f"exit 10.0.0.1 10.0.0.9 {four}", "eth0"))
        admission = chains["input"]
        self.assertEqual(len(admission), 2)
        self.assertFalse(any(rule["limited"] for rule in admission))
        allowed = {41202: ["10.0.0.9"], 41203: four.split(",")}
        for port, sources in allowed.items():
            for source in ("10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.9", PUBLIC):
                hello = packet("eth0", None, source, "10.0.0.1", "udp", port)
                self.assertEqual(verdict(admission, hello), "accept" if source in sources else "drop", (port, source))
                self.assertEqual(verdict(admission, dict(hello, daddr="10.0.0.7")), "drop")
                self.assertEqual(verdict(admission, dict(hello, proto="tcp")), "drop")
                self.assertEqual(verdict(admission, dict(hello, dport=41204)), "drop")
                self.assertEqual(verdict(admission, dict(hello, family=6, saddr="fd00::2", daddr="fd00::1")), "drop")
                tunnelled = dict(hello, iif="fwpoint0")
                self.assertEqual(verdict(chains["input_head"] + admission, tunnelled), "drop")

    def test_roaming_slot_admits_only_new_public_sources_on_the_uplink(self):
        chains = parse(render("exit 10.0.0.1 roam 10.0.0.2", "eth0"))
        roam, fixed = chains["input"]
        self.assertTrue(roam["limited"])
        self.assertFalse(fixed["limited"])
        self.assertIn(("state", False, ["new"]), roam["match"])
        self.assertIn(("iifname", False, "eth0"), roam["match"])
        hello = packet("eth0", None, PUBLIC, "10.0.0.1", "udp", 41202)
        self.assertEqual(verdict([roam], hello), "accept")
        for change in ({"iif": "eth1"}, {"iif": "fwpoint0"}, {"daddr": "10.0.0.8"}, {"proto": "tcp"},
                       {"dport": 41203}, {"state": "established"}, {"family": 6, "saddr": "2001:db8::1"},
                       *({"saddr": source} for source in RESERVED)):
            self.assertEqual(verdict([roam], dict(hello, **change)), "drop", change)
        # Roaming on one slot does not widen its fixed neighbour.
        self.assertEqual(verdict([fixed], dict(hello, dport=41203)), "drop")
        self.assertEqual(verdict([fixed], dict(hello, dport=41203, saddr="10.0.0.2")), "accept")

    def test_source_count_limits(self):
        for count in (1, 4):
            sources = ",".join(f"10.0.0.{n + 2}" for n in range(count))
            chains = parse(render(f"exit 10.0.0.1 {sources}", "eth0"))
            self.assertEqual(len(chains["input"]), 1)
            self.assertEqual(len(chains["input"][0]["match"][0][2]), count)
        for sources in (",", ",,", "10.0.0.2,", ",10.0.0.2", "10.0.0.2,,10.0.0.3",
                        "10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6", "10.0.0.2,10.0.0.2"):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                render(f"exit 10.0.0.1 {sources}", "eth0")
        for config in ("exit 10.0.0.1", "exit", ""):
            with self.subTest(config=config), self.assertRaises(ValueError):
                render(config, "eth0")

    def test_malformed_addresses_are_rejected(self):
        for bad in ("10.0.0.256", "10.0.0", "10.0.0.2.3", "010.0.0.2", "10.0.0.2/32", "10.0.0.0/24", "0x0a000002",
                    "167772162", "::1", "2001:db8::1", "::ffff:10.0.0.2", "10.0.0.2-10.0.0.9", "any", "0.0.0.0",
                    "0.1.2.3", "127.0.0.1", "224.0.0.1", "255.255.255.255", "240.0.0.1", "192.0.2.9",
                    "10.0.0.2;accept", "10.0.0.2}", "{10.0.0.2}", '10.0.0.2"', "10.0.0.2\\", "!=10.0.0.2",
                    "10.0.0.2,roam", "Roam", "roam*", "\u0661\u0660.0.0.2"):
            for config in (f"exit 10.0.0.1 {bad}", f"exit 10.0.0.1 10.0.0.3,{bad}", f"exit {bad} 10.0.0.3"):
                with self.subTest(config=config), self.assertRaises(ValueError):
                    render(config, "eth0")

    def test_removed_slot_leaves_no_rule_behind(self):
        before = render("exit 10.0.0.1 10.0.0.2 roam 10.0.0.77,10.0.0.78", "eth0", True)
        after = render("exit 10.0.0.1 10.0.0.2 roam", "eth0", True)
        for gone in ("fwpoint2", "41204", lease(2), "10.0.0.77", "10.0.0.78"):
            self.assertIn(gone, before)
            self.assertNotIn(gone, after)
        # The surviving slots keep exactly the rules they had.
        self.assertEqual([line for line in before.splitlines() if line in after.splitlines()], after.splitlines())
        middle = render("exit 10.0.0.1 10.0.0.2 10.0.0.77,10.0.0.78", "eth0", True)
        self.assertNotIn("ct state new", middle)
        self.assertNotIn("fwpoint2", middle)
        self.assertEqual(middle.count("masquerade"), 2)

    def test_rendering_is_deterministic(self):
        deny = gateway_policy.DENY
        for public in (False, True):
            first = render(self.CONFIG, "eth0", public)
            self.assertEqual(render(self.CONFIG, "eth0", public), first)
            self.assertEqual(render("  " + self.CONFIG.replace(" ", "\n\t ") + "\n", "eth0", public), first)
            lines = first.splitlines()
            self.assertEqual(len(lines), len(set(lines)))
            self.assertNotIn("", lines)
            self.assertNotRegex(first, r"handle|comment|flush|delete|include|jump|goto|[#$`]")
        self.assertEqual(gateway_policy.DENY, deny)
        self.assertNotEqual(render(self.CONFIG, "eth0", False), render(self.CONFIG, "eth0", True))


if __name__ == "__main__":
    unittest.main()
