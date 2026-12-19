"""Offline kernel-only snapshot preparation. Emit a reviewable patch, never publish."""
import argparse
import difflib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from tools import ci_build as ci
from tools.stage_apk_snapshot import package_filenames, snapshot_url as validated_url

IMAGE = ci.ROOT / "image"
PUBLIC = IMAGE / "apk-repository-public.pem"
ARCHES = ("x86_64", "aarch64")
BASE = "https://packages.fortisnet.io/node-os/snapshots/"


def run(*args, **kwargs):
    subprocess.run(args, check=True, env={**os.environ, "LC_ALL": "C", "APK_CONFIG": "/dev/null"},
                   **kwargs)


def compare(first, second):
    release = ci.verify_kernel(ci.ROOT, first)
    ci.verify_kernel(ci.ROOT, second)
    if (first.samefile(second) or (first / "bzImage").samefile(second / "bzImage")
            or ci.digest(first / "SHA256SUMS") != ci.digest(second / "SHA256SUMS")):
        raise ValueError("need two separate, matching kernel builds")
    return release.removesuffix("-fortis")


def replace_revision(text, version):
    updated, count = re.subn(r"^fortis-linux\t[0-9.]+-r[0-9]+$", "fortis-linux\t" + version,
                             text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError("expected a unique kernel lock row")
    return updated


def snapshot_url(directory):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}\.[1-9]\d*", directory.name):
        raise ValueError("use immutable YYYY-MM-DD.N snapshot IDs")
    return validated_url(BASE + directory.name + "/")


def check_snapshot(directory, runtime, version, kernel, work):
    """Verify both signed indexes and install the locked payloads with no network."""
    config = f"url={snapshot_url(directory)}\n"
    roots = config
    locks = IMAGE / "package-locks"
    if runtime:
        locks /= "runtime"
    keys = work / "keys"
    keys.mkdir()
    shutil.copyfile(PUBLIC, keys / "fortis.pub")
    for arch in ARCHES:
        folder = directory / arch
        index = folder / "Packages.adb"
        run("apk", "--network=no", "--keys-dir", keys, "verify", index)
        config += f"{arch}_index_sha256={ci.digest(index)}\n"
        lock = work / (arch + ".tsv")
        rows = (locks / lock.name).read_text("ascii")
        lock.write_text(replace_revision(rows, version) if arch == ARCHES[0] else rows, "ascii")
        expected = set(package_filenames(lock))
        if arch == ARCHES[0]:
            expected.update(package_filenames(locks / "busybox-vm.tsv"))
        if folder.is_symlink() or any(p.is_symlink() or not p.is_file() for p in folder.iterdir()):
            raise ValueError(f"{folder}: snapshot files must be regular files")
        if {p.name for p in folder.glob("*.apk")} != expected:
            raise ValueError(f"{folder}: package inventory differs from locks")
        target = work / arch
        target.mkdir()
        extra = [] if runtime else [IMAGE / "apk-vendor-keys"]
        run(IMAGE / "install-signed-root.sh", directory, PUBLIC, arch, lock, target, *extra)
        if arch == ARCHES[0]:
            installed = target / "usr/lib/fortis/kernel"
            ci.verify_kernel(ci.ROOT, installed)
            if ci.digest(installed / "bzImage") != ci.digest(kernel / "bzImage"):
                raise ValueError("signed package differs from independent kernel")
        if not runtime:
            continue
        for profile in (("container", "vm-reduced", "vm") if arch == ARCHES[0] else ("container",)):
            archive = folder / (profile + ".rootfs.tar.gz")
            run("openssl", "dgst", "-sha256", "-verify", PUBLIC, "-signature", str(archive) + ".sig", archive)
            roots += f"{arch}_{profile}_sha256={ci.digest(archive)}\n"
            if profile != "container":
                with (work / "embedded").open("wb") as output:
                    run("tar", "-xOzf", archive, "./usr/lib/fortis/kernel/bzImage", stdout=output)
                if ci.digest(work / "embedded") != ci.digest(kernel / "bzImage"):
                    raise ValueError("signed VM archive contains a different kernel")
    return config, roots


def generate(kernel, base, runtime):
    release = ci.verify_kernel(ci.ROOT, kernel).removesuffix("-fortis")
    packages = list((base / "x86_64").glob("fortis-linux-*.apk"))
    if len(packages) != 1 or base.samefile(runtime) or base.name == runtime.name:
        raise ValueError("need distinct base and runtime snapshots and one kernel")
    package = packages[0]
    version = package.name.removeprefix("fortis-linux-").removesuffix(".apk")
    if not re.fullmatch(re.escape(release) + r"-r[0-9]+", version):
        raise ValueError("unexpected kernel package version")
    if ci.digest(package) != ci.digest(runtime / "x86_64" / package.name):
        raise ValueError("kernel packages differ")
    with tempfile.TemporaryDirectory() as tmp:
        a, b = Path(tmp) / "base", Path(tmp) / "runtime"
        a.mkdir()
        b.mkdir()
        base_pin, _ = check_snapshot(base, False, version, kernel, a)
        runtime_pin, roots = check_snapshot(runtime, True, version, kernel, b)
    pins = dict(zip(ci.KERNEL_PINS[:3], (base_pin, runtime_pin, roots)))
    for name in ci.KERNEL_PINS[-2:]:
        pins[name] = replace_revision((IMAGE / name).read_text("ascii"), version)
    receipt = ci.kernel_receipt(ci.ROOT, pins, ci.digest(package))
    pins["kernel-release.json"] = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    return pins


def patch(pins):
    for name, content in pins.items():
        path = IMAGE / name
        old = path.read_text("ascii") if path.exists() else ""
        yield from difflib.unified_diff(old.splitlines(True), content.splitlines(True),
                                      "a/image/" + name if old else "/dev/null", "b/image/" + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("base", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("patch", type=Path)
    args = parser.parse_args()
    pins = generate(args.kernel.resolve(), args.base.resolve(), args.runtime.resolve())
    with args.patch.open("x", encoding="ascii") as output:
        output.writelines(patch(pins))


if __name__ == "__main__":
    main()
