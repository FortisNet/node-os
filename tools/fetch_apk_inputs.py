"""Fetch the byte-pinned vendor APK inputs before entering the signing environment."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re

from tools.build_apk_snapshot import LOCKS
from tools.fetch_sources import archive_name, fetch_source
from tools.stage_apk_snapshot import ARCHITECTURES


def fetch_inputs(architecture, output):
    entries = []
    for line in (LOCKS / f"{architecture}.vendor.tsv").read_text(encoding="ascii").splitlines():
        name, version, digest, url = line.split("\t")
        if archive_name(url) != f"{name}-{version}.apk" or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"invalid vendor pin for {name}")
        entries.append({"name": name, "url": url, "sha256": digest})
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda entry: fetch_source(entry, output), entries))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("architecture", choices=ARCHITECTURES)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        fetch_inputs(args.architecture, args.output)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Vendor APK inputs: {error}\n")


if __name__ == "__main__":
    main()
