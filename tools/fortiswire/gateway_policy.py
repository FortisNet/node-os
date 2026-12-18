"""Render an opt-in Node OS firewall include. Never apply rules or change routing."""
import argparse
import ipaddress
from pathlib import Path
import re

DENY = ("0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,"
        "172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,"
        "198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/3")


def render(config, uplink, public=False):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", uplink) or uplink.startswith(("lo", "fwpoint")):
        raise ValueError("invalid uplink")
    if len(config.encode()) > 4096:
        raise ValueError("gateway configuration exceeds registry limit")
    mode, local, *peers = config.split()
    if mode not in ("exit", "paid-exit", "token-exit") or not 1 <= len(peers) <= 32 or local in peers:
        raise ValueError("expected exit, local IPv4 and 1 to 32 peer IPv4 addresses")
    # Only a whole slot can request roaming. Never interpret an invalid
    # address, an empty list, or a wildcard as permission to roam.
    slots = [None if peer == "roam" else peer.split(",") for peer in peers]
    for sources in slots:
        if sources is None:
            continue
        if len(sources) > 4 or len(sources) != len(set(sources)) or local in sources:
            raise ValueError("expected up to four distinct remote addresses per slot")
    for text in [local, *(source for slot in slots if slot for source in slot)]:
        addr = ipaddress.IPv4Address(text)
        if (str(addr) != text or addr.is_loopback or addr.is_multicast or addr.is_reserved
                or addr.packed[0] == 0 or addr in ipaddress.IPv4Network("192.0.2.0/24")):
            raise ValueError("invalid outer address")
    rules = [
        'insert rule inet fortis input iifname "fwpoint*" drop',
        'add counter inet fortis outbound_tcp',
        'add counter inet fortis outbound_dns',
        f'add rule inet fortis forward iifname "fwpoint*" ip daddr {{ {DENY} }} drop',
        'add table ip fw_exit',
        'add chain ip fw_exit post { type nat hook postrouting priority srcnat; policy accept; }',
    ]
    for i, sources in enumerate(slots):
        port = 41202 + i
        if sources is None:
            # Only new tuples on the designated uplink. The base policy
            # handles established flows without throttling data packets.
            admission = (f'iifname "{uplink}" ip daddr {local} udp dport {port} '
                         f'ip saddr != {{ {DENY} }} ct state new '
                         'limit rate 40/second burst 16 packets counter accept')
        else:
            peer = sources[0] if len(sources) == 1 else "{ " + ", ".join(sources) + " }"
            admission = f'ip saddr {peer} ip daddr {local} udp dport {port} accept'
        tun = f'fwpoint{i}'
        source = f'192.0.2.{1 if i == 0 else i + 2}'
        match = f'iifname "{tun}" oifname "{uplink}" ip saddr {source}'
        forward = f'add rule inet fortis forward {match}'
        rules.extend([
            f'add rule inet fortis input {admission}',
            f'{forward} ip daddr 1.1.1.1 udp dport 53 counter name outbound_dns accept',
            f'{forward} ip daddr 1.1.1.1 tcp dport 53 counter name outbound_dns accept',
            f'add rule inet fortis forward iifname "{uplink}" oifname "{tun}" ip daddr {source} ct state established accept',
            f'add rule ip fw_exit post {match} masquerade',
        ])
        if public:
            rules.extend([
                f'{forward} tcp dport != 53 counter name outbound_tcp accept',
                f'{forward} udp dport != 53 counter accept',
            ])
        else:
            rules.append(f'{forward} tcp dport {{ 80, 443 }} counter name outbound_tcp accept')
    return "\n".join(rules)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("uplink")
    policy = parser.add_mutually_exclusive_group()
    policy.add_argument("--public-transport", action="store_true", help="alias for --profile internet")
    policy.add_argument("--profile", choices=["web", "internet"], default="web")
    args = parser.parse_args()
    print(render(args.config.read_text(), args.uplink, args.public_transport or args.profile == "internet"))
