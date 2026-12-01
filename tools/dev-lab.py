#!/usr/bin/env python3
"""Run a local Node OS lab against a sibling node checkout."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
ARCHITECTURES = {"arm64": "aarch64", "amd64": "x86_64"}
CA = "/shared/tls/ca.pem"


def run(*command, capture=False, cwd=None, env=None, check=True):
    return subprocess.run(command, cwd=cwd, env=env, text=True, check=check,
                          stdout=subprocess.PIPE if capture else None)


def owned_resource(kind, resource, lab):
    template = '{{ index .Config.Labels "org.fortisnet.test-lab" }}'
    if kind == "volume":
        template = '{{ index .Labels "org.fortisnet.test-lab" }}'
    result = subprocess.run(["docker", kind, "inspect", "--format", template, resource],
                            text=True, capture_output=True, check=False)
    if result.returncode:
        if "no such " in result.stderr.lower():
            return False
        raise RuntimeError(result.stderr.strip())
    if result.stdout.strip() != lab:
        raise RuntimeError(f"{resource} exists and belongs to a different lab.")
    return True


class Lab:
    def __init__(self, name):
        self.name = name
        self.node = f"{name}-node"
        self.authority = f"{name}-authority"
        self.volume = f"{name}-shared"

    def up(self, port, image):
        for kind, name in (("container", self.node), ("container", self.authority),
                           ("volume", self.volume)):
            if owned_resource(kind, name, self.name):
                raise RuntimeError(f"{name} already exists. Use status or down.")
        if image is None:
            image = f"fortis-node-os:dev-{self.name}"
            run(ROOT / "image/build-dev-image.sh", image)
        run(ROOT / "image/test-container.sh", image, "--keep", env={
            **os.environ, "FORTIS_TEST_MODE": "debug", "FORTIS_TEST_NAME": self.name,
            "FORTIS_TEST_PORT": str(port),
        })
        self.status()

    def require_running(self):
        for name in (self.node, self.authority):
            if not owned_resource("container", name, self.name):
                raise RuntimeError(f"{name} is missing. Run up first.")
            running = run("docker", "inspect", "--format", "{{.State.Running}}", name, capture=True)
            if running.stdout.strip() != "true":
                raise RuntimeError(f"{name} is stopped. Use down and up to recreate the lab.")

    def report(self):
        address = run("docker", "port", self.authority, "443/tcp", capture=True).stdout.strip()
        url = f"https://{address}"
        with tempfile.TemporaryDirectory(prefix="fortis-dev-lab-") as directory:
            ca = Path(directory) / "ca.pem"
            run("docker", "cp", f"{self.authority}:{CA}", ca)
            context = ssl.create_default_context(cafile=str(ca))
            try:
                with urlopen(f"{url}/node.json", context=context, timeout=5) as response:
                    return url, json.load(response)
            except HTTPError as error:
                with error:
                    if error.code != 404:
                        raise
            # Older bundled nodes serve the health report but omit node.json.
            # They can be inspected here or upgraded to a current release.
            with urlopen(f"{url}/health.json", context=context, timeout=5) as response:
                return url, {"running": json.load(response).get("node")}

    def status(self):
        self.require_running()
        url, report = self.report()
        print(f"Lab: {self.name}\nHTTPS: {url}\nContainer: {self.node}")
        print("Node OS image metadata:")
        print(run("docker", "exec", self.node, "cat", "/etc/fortis-image", capture=True).stdout.rstrip())
        print("Running node:", json.dumps(report.get("running")))

    def update(self, source, release):
        self.require_running()
        help_text = run("docker", "exec", self.node, "fortis", "help", capture=True).stdout
        opt_in = run("docker", "exec", self.node, "grep", "-qx",
                     "FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1", "/etc/fortis/orchestrator.conf",
                     check=False)
        if "--unsigned" not in help_text or opt_in.returncode:
            raise RuntimeError("The lab lacks unsigned debug support. Recreate it from this Node OS checkout.")
        if release is None:
            if not (source / "scripts/build-native-release.sh").is_file():
                raise RuntimeError(f"{source} does not contain the node release builder. Check --source.")
            docker_arch = run("docker", "version", "--format", "{{.Server.Arch}}", capture=True).stdout.strip()
            if docker_arch not in ARCHITECTURES:
                raise RuntimeError(f"Unsupported Docker architecture: {docker_arch}")
            architecture = ARCHITECTURES[docker_arch]
            version = f"local-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{os.getpid()}"
            verification = subprocess.run(["python3", "scripts/native_release.py", "--check-inputs"],
                                          cwd=source, capture_output=True, check=False)
            if verification.returncode:
                print("Verifying the current node checkout before packaging.", flush=True)
                run("make", "lean-verify", cwd=source)
            run("./scripts/build-native-release.sh", version, architecture, cwd=source)
            release = source / "dist/native-releases" / version / architecture
        manifest = dict(line.split("=", 1) for line in (release / "manifest").read_text().splitlines())
        upload = run("docker", "exec", self.node, "mktemp", "-d", "/tmp/fortis-dev-update.XXXXXX",
                     capture=True).stdout.strip()
        try:
            for file in ("fortis-node", "manifest"):
                run("docker", "cp", release / file, f"{self.node}:{upload}/{file}")
            run("docker", "exec", "-e", "FORTIS_NATIVE_WAIT_LOCK=1", self.node, "fortis",
                "update", "--unsigned", upload)
            url, report = self.report()
            running = report.get("running") or {}
            if any(running.get(key) != manifest[key] for key in ("version", "sha256")):
                raise RuntimeError(f"The node at {url} is not serving the uploaded package: {running}")
            print(f"Serving {running['version']} ({running['sha256']}) at {url}")
        finally:
            run("docker", "exec", self.node, "sh", "-ec",
                'rm -f "$1/manifest" "$1/fortis-node"; rmdir "$1"', "cleanup", upload, check=False)

    def down(self):
        # Check every resource before deleting any of them.
        containers = [name for name in (self.node, self.authority)
                      if owned_resource("container", name, self.name)]
        has_volume = owned_resource("volume", self.volume, self.name)
        for name in containers:
            run("docker", "stop", name)
            run("docker", "rm", "-v", name)
        if has_volume:
            run("docker", "volume", "rm", self.volume)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="fortis-dev", help="lab name, starting with fortis-")
    commands = parser.add_subparsers(dest="command", required=True)
    up = commands.add_parser("up", help="start a loopback HTTPS lab")
    up.add_argument("--port", type=int, default=18443)
    up.add_argument("--image", help="use an already built debug-capable Node OS image")
    update = commands.add_parser("update", help="build and install the node from your checkout")
    update.add_argument("--source", type=Path, default=ROOT.parent / "node")
    update.add_argument("--release", type=Path, help="install an existing native package instead")
    commands.add_parser("status", help="show the HTTPS URL and running release")
    commands.add_parser("down", help="remove this lab and its test data")
    args = parser.parse_args()
    if not re.fullmatch(r"fortis-[A-Za-z0-9_.-]+", args.name):
        parser.error("the lab name must start with fortis- and use letters, digits, dots, dashes or underscores")
    lab = Lab(args.name)
    try:
        if args.command == "up":
            if not 1 <= args.port <= 65535:
                parser.error("port must be between 1 and 65535")
            lab.up(args.port, args.image)
        elif args.command == "update":
            lab.update(args.source.resolve(), args.release.resolve() if args.release else None)
        elif args.command == "status":
            lab.status()
        else:
            lab.down()
    except (OSError, RuntimeError, ValueError, KeyError, URLError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"dev-lab: {error}\n")


if __name__ == "__main__":
    main()
