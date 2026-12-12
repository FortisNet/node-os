#!/usr/bin/env python3
"""Check HTTPS, SSH and reboot identity on an already provisioned Node OS VM."""

import argparse
import json
from pathlib import Path
import re
import ssl
import subprocess
from urllib.parse import urlsplit
from urllib.request import urlopen


def collect(url, target, key, port, ca):
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
           "-p", str(port)]
    if key:
        ssh += ["-i", str(key), "-o", "IdentitiesOnly=yes"]
    output = subprocess.check_output(ssh + ["--", target,
        'set -e; cat /etc/fortis-image; printf "boot_id="; cat /proc/sys/kernel/random/boot_id; '
        'printf "health=\n"; doas env FORTIS_NATIVE_WAIT_LOCK=1 fortis status'],
        text=True, timeout=30)
    metadata, separator, status = output.partition("\nhealth=\n")
    if not separator or not status.strip():
        raise ValueError("SSH did not return the node health report.")
    image = dict(line.split("=", 1) for line in metadata.splitlines() if "=" in line)
    # The status command writes the release ledger before the health object.
    ssh_health = json.loads(status.strip().splitlines()[-1])

    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    health_url = url + "/health.json"
    with urlopen(health_url, context=context, timeout=10) as response:
        if response.geturl() != health_url:
            raise ValueError("The public health endpoint redirected to another URL.")
        health = json.load(response)
    if ssh_health.get("identity") != health.get("identity"):
        raise ValueError("The SSH and HTTPS checks did not report the same node identity.")
    return image, health


def check(image, health, expected_commit, previous):
    if image.get("commit") != expected_commit:
        raise ValueError(f"Expected Node OS commit {expected_commit}, found {image.get('commit')}")
    node = health.get("node") or {}
    identity = health.get("identity") or {}
    orchestrator = health.get("orchestrator") or {}
    runs_in = orchestrator.get("runsIn", health.get("runsIn"))
    if runs_in != "machine" or health.get("status") != 200 or node.get("state") != "serving":
        raise ValueError("HTTPS health did not report a serving Node OS machine.")
    boot_id, did, machine = image.get("boot_id"), identity.get("did"), identity.get("machine")
    if not boot_id or not did or not machine or not node.get("version"):
        raise ValueError("Boot ID, DID, machine ID or running node version is missing.")
    report = {"commit": expected_commit, "bootId": boot_id, "did": did, "machine": machine,
              "nodeVersion": node["version"]}
    if previous is not None:
        if any(report[field] != previous.get(field) for field in ("commit", "did", "machine")):
            raise ValueError("Node OS commit, DID or machine ID changed across reboot.")
        if boot_id == previous.get("bootId") or not previous.get("bootId"):
            raise ValueError("The previous report does not show a different boot.")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="public HTTPS root URL")
    parser.add_argument("--ssh", required=True, help="SSH destination, for example alpine@ADDRESS")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--identity-file", type=Path)
    parser.add_argument("--ca", type=Path, help="use a private test CA")
    parser.add_argument("--expected-commit", required=True, help="full commit of the uploaded release image")
    parser.add_argument("--previous", type=Path, help="JSON report collected before reboot")
    parser.add_argument("--report", type=Path, help="save the JSON result")
    args = parser.parse_args()
    url = urlsplit(args.url)
    if (url.scheme != "https" or not url.hostname or url.username or url.password or
            url.path not in ("", "/") or url.query or url.fragment):
        parser.error("URL must be an HTTPS origin")
    if not re.fullmatch("[0-9a-f]{40}", args.expected_commit) or not 1 <= args.ssh_port <= 65535:
        parser.error("expected commit must be a full Git SHA and SSH port must be between 1 and 65535")
    if args.previous and args.report and args.previous.resolve() == args.report.resolve():
        parser.error("use separate files for the reports before and after reboot")
    try:
        previous = json.loads(args.previous.read_text()) if args.previous else None
        report = check(*collect(args.url.rstrip("/"), args.ssh, args.identity_file, args.ssh_port, args.ca),
                       args.expected_commit, previous)
        result = json.dumps(report, indent=2) + "\n"
        if args.report:
            args.report.write_text(result)
        print(result, end="")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"check-cloud-boot: {error}\n")


if __name__ == "__main__":
    main()
