"""Offline reference model for testing capacity and evidence handling only."""
import contextlib
import ipaddress
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

from test_support.enrollment import Authority, pool, require


def available(policy):
    # Match bootstrap exactly. Even revoked rows are not automatically reusable.
    slots = set(Authority.automatic_slots(policy))
    with contextlib.closing(sqlite3.connect("file:registry.sqlite3?mode=ro",
                                           uri=True, timeout=1)) as db:
        occupied = {slot for slot, in db.execute("SELECT slot FROM devices")}
    return len(slots - occupied)


def ssh(role, address, payload):
    # The two independent forced commands are selected by key, never by
    # interpolating a shell command or accepting an address from the canary.
    return subprocess.run([
        "ssh", "-T", "-F", "/dev/null", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
        "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=./health.hosts",
        "-oGlobalKnownHostsFile=/dev/null", "-oConnectTimeout=3",
        "-oClearAllForwardings=yes", "-i", f"./{role}.identity",
        "monitor@" + str(ipaddress.IPv4Address(address))],
        input=payload, stdout=subprocess.PIPE, check=True, timeout=11).stdout


def cycle(expected, probe_host, gateway_host, run=ssh, clock=time.time):
    expected = str(ipaddress.IPv4Address(expected))
    response = run("canary", probe_host, b"")
    require(len(response) <= 64)
    stamp, observed = response.decode("ascii").split()
    require(observed == expected and stamp.isdecimal() and len(stamp) <= 11)
    checked = int(stamp)
    require(int(clock()) - 20 < checked <= int(clock()))
    policy = json.loads(Path("accounts.json").read_bytes())
    require(expected == policy["gateway"] or expected in pool(policy["gateway"]).get("backups", {}))
    free = available(policy)
    run("receipt", gateway_host, f"{checked} {expected} {free}\n".encode("ascii"))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: gateway_health.py EXPECTED_EXIT CANARY_ADMIN_IP GATEWAY_ADMIN_IP")
    cycle(*sys.argv[1:])
