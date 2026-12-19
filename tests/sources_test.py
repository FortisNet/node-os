#!/usr/bin/env python3
"""Exercise source-manifest checks and cache writes with no network access."""

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest import mock
from urllib.error import URLError
from urllib.request import Request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import build_apk_snapshot, ci_build, fetch_sources


class SourcesTest(unittest.TestCase):
    archive = b"example source archive\n"

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.manifest = self.directory / "sources.json"
        self.cache = self.directory / ".deps"
        self.entry = {
            "name": "example",
            "version": "1.0",
            "url": "https://example.org/example-1.0.tar.xz",
            "sha256": hashlib.sha256(self.archive).hexdigest(),
            "license": "MIT",
            "releasesUrl": "https://example.org/releases",
            "securityUrl": "https://example.org/security",
            "owner": "unassigned",
        }
        self.destination = self.cache / "example-1.0.tar.xz"

    def load(self, *entries):
        self.manifest.write_text(json.dumps({
            "schemaVersion": 1,
            "sources": entries,
            "references": {"other": "tools/example.sh"},
        }))
        return fetch_sources.load_sources(self.manifest)

    def fake_download(self, url, output):
        self.assertEqual(url, self.entry["url"])
        output.write(self.archive)

    def test_loads_manifest(self):
        self.assertEqual(self.load(self.entry), {"example": self.entry})

    def test_rejects_invalid_entries(self):
        missing = dict(self.entry)
        del missing["version"]
        for entries, reason in (
            ((missing,), "missing.*version"),
            ((dict(self.entry, surprise=True),), "unknown.*surprise"),
            ((self.entry, self.entry), "duplicate name"),
            ((dict(self.entry, url="http://example.org/archive.tar"),), "https"),
            ((dict(self.entry, releasesUrl="http://example.org/releases"),), "https"),
            ((dict(self.entry, sha256="A" * 64),), "sha256"),
            ((dict(self.entry, sha256="a" * 63),), "sha256"),
            ((dict(self.entry, sha256=None),), "sha256"),
            ((dict(self.entry, url="https://example.org/%2e%2e"),), "archive filename"),
            ((dict(self.entry, url="https://user@example.org/example.tar"),), "https"),
            ((self.entry, dict(self.entry, name="another")), "archive filename"),
        ):
            name = entries[-1]["name"]
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, name + ".*" + reason):
                self.load(*entries)

    def test_planned_source_cannot_be_fetched(self):
        entry = self.load(dict(self.entry, status="planned", sha256=None))["example"]
        with mock.patch.object(fetch_sources, "download") as download:
            with self.assertRaisesRegex(ValueError, "example.*planned"):
                fetch_sources.fetch_source(entry, self.cache)
            download.assert_not_called()
        self.assertFalse(self.cache.exists())

    def test_retired_vpn_is_absent_from_image_inputs(self):
        image = ROOT / "image"
        for arch in ("x86_64", "aarch64"):
            lock = image / "package-locks" / (arch + ".tsv")
            runtime = lock.parent / "runtime" / lock.name
            for inventory in (lock, runtime):
                self.assertNotIn("wireguard", inventory.read_text().lower())
            if arch == "x86_64":
                for inventory in (lock, runtime):
                    package = ci_build.check_kernel_receipt(ROOT)["package"]
                    self.assertIn(package, build_apk_snapshot.package_filenames(inventory))
            subprocess.run([image / "select-package-lock.sh", image / "packages.container", lock],
                           check=True, capture_output=True)
        policy = (image / "files/nftables.nft").read_text()
        for name in ("wireguard", "fortis-wg0", "51820"):
            self.assertNotIn(name, policy)
        self.assertIn("hook forward priority filter; policy drop;", policy)
        self.assertIn("hook input priority filter; policy drop;", policy)

    def test_kernel_revision_from_lock(self):
        locks = ["fortis-linux-6.18.66-r2.apk"]
        self.assertEqual(build_apk_snapshot.kernel_revision(locks, "6.18.66-fortis"), "2")
        for release in ("6.18.65-fortis", "6.18.66", "6.18.66-other"):
            with self.assertRaisesRegex(ValueError, "package lock"):
                build_apk_snapshot.kernel_revision(locks, release)
        with self.assertRaisesRegex(ValueError, "package lock"):
            build_apk_snapshot.kernel_revision([], "6.18.66-fortis")

    def test_snapshot_rejects_stale_kernel_before_signing(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "linux").mkdir()
            with mock.patch.object(build_apk_snapshot, "apk") as apk:
                with self.assertRaisesRegex(ValueError, "kernel artifact layout"):
                    build_apk_snapshot.build_snapshot("x86_64", root, root, root, root,
                                                      root / "key", root / "pub", root / "out")
                apk.assert_not_called()

    def test_real_manifest_validates(self):
        entries = fetch_sources.load_sources(ROOT / "image/sources.json")
        self.assertEqual(set(entries), {
            "linux", "musl", "limine", "openssh", "crun", "nftables",
            "libnftnl", "libmnl", "e2fsprogs", "busybox", "alpine-aports",
            "musl-cross-make", "gcc", "binutils", "openssl", "zlib", "ca-certificates-bundle", "util-linux",
            "gmp", "jansson", "json-c", "libcap", "libeconf", "libseccomp",
            "doas", "ncurses", "readline", "readline-patch-001", "readline-patch-002", "readline-patch-003",
            "chrony", "dhcpcd", "dosfstools", "libnvme", "nvme-cli",
            "gcc-release", "argp-standalone", "skalibs", "utmps", "fortify-headers", "apk-tools", "mbedtls",
        })
        recipe_dir = ROOT / "image"
        built = {recipe.parent.name for recipe in recipe_dir.glob("*/compile.sh")}
        inputs = {"linux", "apk-tools", "mbedtls", "alpine-aports", "libmnl", "libnftnl", "musl-cross-make", "gcc", "binutils"}
        inputs.update({"gcc-release", "argp-standalone", "skalibs", "utmps", "fortify-headers", "libnvme", "readline", "readline-patch-001", "readline-patch-002", "readline-patch-003"})
        self.assertEqual(set(entries), built | inputs)
        self.assertEqual(built & inputs, set())
        for component, entry in entries.items():
            self.assertIsNone(entry.get("status"), component)
        references = json.loads((ROOT / "image/sources.json").read_text())["references"]
        self.assertEqual(set(references), {"gvisor", "mbedtls"})
        self.assertTrue(all((ROOT / path).is_file() for path in references.values()))

    def test_apk_builder_uses_the_catalog_pin(self):
        entry = fetch_sources.load_sources(ROOT / "image/sources.json")["apk-tools"]
        recipe = (ROOT / "image/kernel/Dockerfile.disk").read_text()
        self.assertIn("--checksum=sha256:" + entry["sha256"], recipe)
        self.assertIn("https://packages.fortisnet.io/node-os/sources/" + entry["sha256"], recipe)

    def test_download_verified_and_cached(self):
        with mock.patch.object(fetch_sources, "download", side_effect=self.fake_download) as download:
            self.assertEqual(fetch_sources.fetch_source(self.entry, self.cache), self.destination)
            self.assertEqual(fetch_sources.fetch_source(self.entry, self.cache), self.destination)
            download.assert_called_once()
        self.assertEqual(self.destination.read_bytes(), self.archive)
        self.assertEqual(list(self.cache.iterdir()), [self.destination])

    def test_mirror_download_is_verified_before_use(self):
        mirror = "https://packages.example.org/sources/"
        with mock.patch.object(fetch_sources, "download", side_effect=lambda _, output: output.write(self.archive)) as download:
            self.assertEqual(fetch_sources.fetch_source(self.entry, self.cache, mirror), self.destination)
            download.assert_called_once()
            self.assertEqual(download.call_args.args[0], mirror + self.entry["sha256"])
        self.assertEqual(self.destination.read_bytes(), self.archive)

    def test_corrupt_or_unreachable_mirror_falls_back_to_upstream(self):
        mirror = "https://packages.example.org/sources/"
        for interrupted in (False, True):
            def download(url, output):
                if url.startswith(mirror):
                    output.write(b"long incorrect body" * 12)
                    if interrupted:
                        raise URLError("connection lost")
                else:
                    self.fake_download(url, output)

            cache = self.cache / str(interrupted)
            with self.subTest(interrupted=interrupted), mock.patch.object(fetch_sources, "download", side_effect=download):
                self.assertEqual(fetch_sources.fetch_source(self.entry, cache, mirror).read_bytes(), self.archive)

    def test_corrupt_cached_file_is_refused_and_preserved(self):
        self.cache.mkdir()
        self.destination.write_bytes(b"old corrupt download")
        with mock.patch.object(fetch_sources, "download") as download:
            with self.assertRaisesRegex(ValueError, "example.*SHA-256 mismatch"):
                fetch_sources.fetch_source(self.entry, self.cache)
            download.assert_not_called()
        self.assertEqual(self.destination.read_bytes(), b"old corrupt download")
        self.assertEqual(list(self.cache.iterdir()), [self.destination])

    def test_wrong_hash_and_interrupted_download_leave_no_file(self):
        def wrong(_url, output):
            output.write(b"bad")

        def interrupted(_url, output):
            output.write(b"partial")
            raise URLError("connection lost")

        for fake, error in ((wrong, ValueError), (interrupted, URLError)):
            with self.subTest(fake=fake.__name__):
                with mock.patch.object(fetch_sources, "download", side_effect=fake):
                    with self.assertRaises(error):
                        fetch_sources.fetch_source(self.entry, self.cache)
                self.assertEqual(list(self.cache.iterdir()), [])

    def test_concurrent_cache_file_is_verified_without_overwriting(self):
        def simultaneous(url, output):
            self.fake_download(url, output)
            self.destination.write_bytes(b"another download with the wrong hash")

        with mock.patch.object(fetch_sources, "download", side_effect=simultaneous):
            with self.assertRaisesRegex(ValueError, "example.*SHA-256 mismatch"):
                fetch_sources.fetch_source(self.entry, self.cache)
        self.assertEqual(self.destination.read_bytes(), b"another download with the wrong hash")
        self.assertEqual(list(self.cache.iterdir()), [self.destination])

    def test_symlink_in_cache_is_refused(self):
        self.cache.mkdir()
        self.destination.symlink_to(self.directory / "missing")
        with mock.patch.object(fetch_sources, "download") as download:
            with self.assertRaisesRegex(ValueError, "example.*regular file"):
                fetch_sources.fetch_source(self.entry, self.cache)
            download.assert_not_called()
        self.assertTrue(self.destination.is_symlink())

    def test_download_streams_https_and_rejects_downgrade(self):
        with mock.patch.object(fetch_sources, "build_opener") as build_opener:
            build_opener.return_value.open.return_value = io.BytesIO(self.archive)
            output = io.BytesIO()
            fetch_sources.download(self.entry["url"], output)
            self.assertEqual(output.getvalue(), self.archive)
            redirect = build_opener.call_args.args[0]
        request = Request(self.entry["url"])
        with self.assertRaisesRegex(ValueError, "https"):
            redirect.redirect_request(request, None, 302, "redirect", {}, "http://example.org/source")
        target = "https://mirror.example.org/source"
        self.assertEqual(redirect.redirect_request(request, None, 302, "redirect", {}, target).full_url, target)

    def test_command_reports_unknown_source(self):
        result = subprocess.run([sys.executable, str(ROOT / "tools/fetch_sources.py"), "missing"],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown source: missing", result.stderr)


if __name__ == "__main__":
    unittest.main()
