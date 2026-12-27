"""Fault hop for the Android lifecycle harness, inside the lab's Docker client.

Sits between the emulator relay and the private gateway and forwards the
encrypted outer UDP unchanged. The harness writes one JSON object to the
control file to drop one direction, lose a share of packets, or delay and
reorder them. Nothing here touches the host: both sockets live in the
container's own network namespace.

  python3 lifecycle_impair.py GATEWAY_ADDRESS [CONTROL_FILE]

Control keys, all optional: up_drop, down_drop (bool), loss (percent, both
directions), delay_ms (added to every packet), reorder (percent of packets
held for a further 3 x delay_ms, so they arrive after later ones).
"""
import heapq
import json
import os
import random
import select
import socket
import sys
import time

LISTEN = ("127.0.0.2", 41202)


def settings(path, cache):
    """Re-read the control file when it changes. Bad input means no fault."""
    try:
        stamp = os.stat(path).st_mtime_ns
    except OSError:
        return {}
    if cache.get("stamp") != stamp:
        try:
            with open(path, encoding="ascii") as stream:
                value = json.load(stream)
            cache["value"] = value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            cache["value"] = {}
        cache["stamp"] = stamp
    return cache["value"]


def fate(rule, upward, chance=random.random):
    """None to drop a packet, otherwise the seconds to hold it."""
    if rule.get("up_drop" if upward else "down_drop"):
        return None
    if chance() * 100 < float(rule.get("loss", 0)):
        return None
    delay = float(rule.get("delay_ms", 0)) / 1000
    if chance() * 100 < float(rule.get("reorder", 0)):
        delay += 3 * max(delay, 0.05)
    return delay


def main(gateway, control):
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind(LISTEN)
    lanes = {}      # relay source -> socket towards the gateway
    owners = {}     # that socket -> relay source
    held = []
    cache = {}
    order = 0
    while True:
        wait = max(0.0, held[0][0] - time.monotonic()) if held else 0.5
        ready, _, _ = select.select([front] + list(owners), [], [], min(wait, 0.5))
        rule = settings(control, cache)
        for item in ready:
            try:
                if item is front:
                    packet, source = front.recvfrom(65536)
                    if source not in lanes:
                        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        upstream.connect((gateway, 41202))
                        lanes[source] = upstream
                        owners[upstream] = source
                    target, upward = (lanes[source], None), True
                else:
                    packet = item.recv(65536)
                    target, upward = (front, owners[item]), False
            except OSError:
                continue  # A stopped gateway answers with ICMP. Stay up.
            hold = fate(rule, upward)
            if hold is None:
                continue
            order += 1
            heapq.heappush(held, (time.monotonic() + hold, order, target, packet))
        now = time.monotonic()
        while held and held[0][0] <= now:
            _, _, (out, address), packet = heapq.heappop(held)
            try:
                if address is None:
                    out.send(packet)
                else:
                    out.sendto(packet, address)
            except OSError:
                pass


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "/run/fw/impair.json")
