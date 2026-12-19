"""Stage one architecture of a pinned APK snapshot for offline verification."""

import argparse
from datetime import date
from http.client import HTTPException
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

from tools.fetch_sources import https_url, verify_archive


ARCHITECTURES = ("x86_64", "aarch64")
SNAPSHOT_PATH = re.compile(r"/node-os/snapshots/([0-9]{4}-[0-9]{2}-[0-9]{2})\.[1-9][0-9]*/")
PACKAGE_LOCK_LINE = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9+._-]*)\t([0-9][a-zA-Z0-9._-]*)")


class RefuseRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"the pinned APK endpoint redirected {req.full_url} (HTTP {code})")


def snapshot_url(url):
    parsed = https_url(url)
    path = SNAPSHOT_PATH.fullmatch(parsed.path)
    if not path or "?" in url or "#" in url:
        raise ValueError("expected an HTTPS snapshot URL ending in /node-os/snapshots/YYYY-MM-DD.revision/")
    date.fromisoformat(path[1])
    return url


def package_filenames(lock):
    names = set()
    files = []
    with lock.open(encoding="ascii", newline="") as source:
        for number, line in enumerate(source, 1):
            match = PACKAGE_LOCK_LINE.fullmatch(line.removesuffix("\n"))
            if not match or match[1] in names:
                raise ValueError(f"{lock}:{number}: expected a unique package name and version separated by a tab")
            names.add(match[1])
            files.append(f"{match[1]}-{match[2]}.apk")
    if not files:
        raise ValueError(f"{lock}: the package lock is empty")
    return files


def verify_kernel_download(base, package):
    """Bind official kernel downloads to the same release as the local driver."""
    from tools import ci_build
    root = ci_build.ROOT
    for name in ci_build.KERNEL_PINS[:2]:
        if f"url={base}" in (root / "image" / name).read_text("ascii").splitlines():
            receipt = ci_build.check_kernel_receipt(root)
            if package.name != receipt["package"] or ci_build.digest(package) != receipt["apk_sha256"]:
                raise ValueError("kernel APK differs from the release receipt")
            return


def stage_snapshot(url, architecture, lock, index_sha256, output):
    base = snapshot_url(url)
    if architecture not in ARCHITECTURES:
        raise ValueError(f"unsupported APK architecture: {architecture}")
    if not re.fullmatch(r"[0-9a-f]{64}", index_sha256):
        raise ValueError("the signed index SHA-256 must contain 64 lowercase hexadecimal digits")
    files = package_filenames(lock)
    if len(files) != len(set(files)):
        raise ValueError("the package lock contains colliding APK filenames")
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"APK snapshot destination already exists: {output}")

    # Direct HTTPS keeps network access within the configured endpoint.
    client = build_opener(ProxyHandler({}), RefuseRedirects())
    with TemporaryDirectory(prefix=".apk-snapshot-", dir=output.parent) as work:
        snapshot = Path(work) / "snapshot"
        packages = snapshot / architecture
        packages.mkdir(parents=True)
        for filename in ("Packages.adb", *files):
            target = packages / filename
            with client.open(f"{base}{architecture}/{filename}", timeout=60) as response, target.open("xb") as handle:
                shutil.copyfileobj(response, handle)
                length = response.headers.get("Content-Length")
                if length is not None and handle.tell() != int(length):
                    raise ValueError(f"incomplete HTTPS download: {filename}")
            if filename == "Packages.adb":
                verify_archive({"name": architecture, "sha256": index_sha256}, target)
            elif filename.startswith("fortis-linux-"):
                verify_kernel_download(base, target)
        # Expose the whole staged snapshot at once. APK will verify every
        # signature and package against the pinned index during offline assembly.
        snapshot.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="versioned HTTPS snapshot base URL")
    parser.add_argument("architecture", choices=ARCHITECTURES)
    parser.add_argument("lock", type=Path, help="tab-separated package names and exact versions")
    parser.add_argument("index_sha256", help="trusted SHA-256 of the signed Packages.adb")
    parser.add_argument("output", type=Path, help="new staging directory under an existing parent")
    args = parser.parse_args()
    try:
        stage_snapshot(args.url, args.architecture, args.lock, args.index_sha256, args.output)
    except (ValueError, OSError, HTTPException) as error:
        parser.exit(1, f"APK snapshot: {error}\n")


if __name__ == "__main__":
    main()
