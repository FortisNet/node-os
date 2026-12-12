#!/usr/bin/env python3
"""Read image/sources.json and cache one HTTPS source archive in .deps.

Verify its pinned SHA-256 before making it visible. Preserve existing files
and leave extraction, signature verification when making a pin, and builds
to their respective tools.
"""

import argparse
import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
from tempfile import NamedTemporaryFile
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, build_opener


ROOT = Path(__file__).resolve().parents[1]
FIELDS = {"name", "version", "url", "sha256", "license", "releasesUrl", "securityUrl", "owner"}


def https_url(value):
    if isinstance(value, str) and not re.search(r"[\s\\\x00-\x20\x7f]", value):
        try:
            parsed = urlsplit(value)
            if (parsed.scheme == "https" and parsed.hostname and parsed.netloc == parsed.netloc.strip()
                    and parsed.username is None and not parsed.fragment):
                return parsed
        except ValueError:
            pass
    raise ValueError("expected an https URL without credentials or a fragment")


def archive_name(url):
    name = unquote(https_url(url).path.rsplit("/", 1)[-1])
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name):
        raise ValueError("expected a safe archive filename in the URL")
    return name


def load_sources(path):
    with path.open(encoding="utf-8") as source:
        manifest = json.load(source)
    if (not isinstance(manifest, dict) or set(manifest) != {"schemaVersion", "sources", "references"}
            or type(manifest["schemaVersion"]) is not int or manifest["schemaVersion"] != 1):
        raise ValueError("expected a source manifest with schemaVersion 1, sources and references")

    references = manifest["references"]
    if (not isinstance(references, dict) or not references
            or any(not name or not isinstance(value, str)
                   or not re.fullmatch(r"[A-Za-z0-9._/-]+", value)
                   or PurePosixPath(value).is_absolute() or ".." in PurePosixPath(value).parts
                   for name, value in references.items())):
        raise ValueError("references must map names to repository-relative paths")
    if not isinstance(manifest["sources"], list) or not manifest["sources"]:
        raise ValueError("sources must be a non-empty list")

    entries, filenames = {}, set()
    for index, entry in enumerate(manifest["sources"], 1):
        if not isinstance(entry, dict):
            raise ValueError(f"source #{index}: expected an object")
        name = entry.get("name", f"#{index}")
        try:
            filename = validate_entry(entry)
            if name in entries:
                raise ValueError("duplicate name")
            if filename in filenames:
                raise ValueError(f"duplicate archive filename: {filename}")
        except ValueError as error:
            raise ValueError(f"source {name}: {error}") from error
        entries[name] = entry
        filenames.add(filename)
    return entries


def validate_entry(entry):
    missing = FIELDS - entry.keys()
    unknown = entry.keys() - FIELDS - {"status"}
    if missing:
        raise ValueError("missing fields: " + ", ".join(sorted(missing)))
    if unknown:
        raise ValueError("unknown fields: " + ", ".join(sorted(unknown)))
    for field in sorted(FIELDS - {"sha256"}):
        value = entry[field]
        if not isinstance(value, str) or not value.strip() or value != value.strip():
            raise ValueError(f"{field} must be a non-empty string without surrounding whitespace")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", entry["name"]):
        raise ValueError("name must contain only lowercase letters, digits and hyphens")
    if "status" in entry and entry["status"] != "planned":
        raise ValueError("status must be planned when present")
    digest = entry["sha256"]
    if not (entry.get("status") == "planned" and digest is None):
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("sha256 must be 64 lowercase hexadecimal digits")
    for field in ("url", "releasesUrl", "securityUrl"):
        try:
            https_url(entry[field])
        except ValueError as error:
            raise ValueError(f"{field}: {error}") from error
    return archive_name(entry["url"])


class HTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, output):
    https_url(url)
    with build_opener(HTTPSRedirect()).open(url, timeout=60) as response:
        shutil.copyfileobj(response, output)


def verify_archive(entry, path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"{entry['name']}: {path} must be a regular file")
    with path.open("rb") as archive:
        digest = hashlib.sha256()
        for chunk in iter(lambda: archive.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual != entry["sha256"]:
        raise ValueError(f"{entry['name']}: SHA-256 mismatch for {path.name}: "
                         f"expected {entry['sha256']}, got {actual}")


def fetch_source(entry, cache, mirror=None):
    if entry.get("status") == "planned":
        raise ValueError(f"{entry['name']}: source is planned and cannot be fetched")
    destination = cache / archive_name(entry["url"])
    try:
        verify_archive(entry, destination)
    except FileNotFoundError:
        pass
    else:
        return destination

    cache.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=cache, prefix=f".{destination.name}.", suffix=".download") as output:
        temporary = Path(output.name)
        upstream = True
        if mirror:
            origin = https_url(mirror)
            if origin.query or not origin.path.endswith("/"):
                raise ValueError("source archive mirror must be an HTTPS directory URL")
            try:
                download(mirror + entry["sha256"], output)
                output.flush()
                verify_archive(entry, temporary)
            except (HTTPException, OSError, ValueError) as error:
                print(f"fetch_sources: {entry['name']}: mirror failed ({error}); trying upstream",
                      file=sys.stderr)
                output.seek(0)
                output.truncate()
            else:
                upstream = False
        if upstream:
            download(entry["url"], output)
            output.flush()
            verify_archive(entry, temporary)
        temporary.chmod(0o644)
        # Publish the checked file only if the destination is still absent.
        # If another fetch won the race, its file must also match our pin.
        try:
            destination.hardlink_to(temporary)
        except FileExistsError:
            verify_archive(entry, destination)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="source name from image/sources.json")
    args = parser.parse_args()
    manifest = ROOT / "image" / "sources.json"
    try:
        entries = load_sources(manifest)
        if args.name not in entries:
            raise ValueError(f"unknown source: {args.name}")
        print(fetch_source(entries[args.name], ROOT / ".deps", os.environ.get("FORTIS_SOURCE_ARCHIVE_MIRROR")))
    except (HTTPException, OSError, ValueError) as error:
        parser.exit(1, f"fetch_sources: {error}\n")


if __name__ == "__main__":
    main()
