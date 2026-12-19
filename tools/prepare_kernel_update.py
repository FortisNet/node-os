"""Build new immutable snapshots from verified local inputs on the offline signer."""
import argparse
import os
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory

from tools.kernel_snapshot import (ARCHES, IMAGE, PUBLIC, ci, compare, generate, package_filenames,
                                   patch, replace_revision, run, snapshot_url)


def pinned_snapshot(store, config, keys):
    fields = dict(line.split("=", 1) for line in (IMAGE / config).read_text("ascii").splitlines())
    directory = store / fields["url"].rstrip("/").split("/")[-1]
    if snapshot_url(directory) != fields["url"]:
        raise ValueError("unexpected base snapshot URL")
    for arch in ARCHES:
        index = directory / arch / "Packages.adb"
        if ci.digest(index) != fields[arch + "_index_sha256"]:
            raise ValueError("stale input snapshot")
        run("apk", "--network=no", "--keys-dir", keys, "verify", index)
    return directory


def stage(old, new, package, version, key, project_keys, runtime):
    locks = IMAGE / "package-locks"
    if runtime:
        locks /= "runtime"
    new.mkdir()
    for arch in ARCHES:
        src, dest = old / arch, new / arch
        dest.mkdir()
        lock = locks / (arch + ".tsv")
        names = package_filenames(lock)
        if arch == ARCHES[0]:
            names += package_filenames(locks / "busybox-vm.tsv")
        vendor = {}
        if not runtime:
            for line in (locks / (arch + ".vendor.tsv")).read_text("ascii").splitlines():
                name, rev, digest, _ = line.split("\t")
                vendor[f"{name}-{rev}.apk"] = digest
        for name in names:
            if name.startswith("fortis-linux-"):
                shutil.copyfile(package, dest / package.name)
            else:
                shutil.copyfile(src / name, dest / name)
                if name in vendor and ci.digest(dest / name) != vendor[name]:
                    raise ValueError("vendor package digest mismatch")
        project = [p for p in dest.glob("*.apk") if p.name not in vendor]
        run("apk", "--network=no", "--keys-dir", project_keys, "verify", *project)
        if vendor:
            run("apk", "--network=no", "--keys-dir", IMAGE / "apk-vendor-keys", "verify",
                *(dest / name for name in vendor))
        if arch == ARCHES[0]:
            keys = project_keys if runtime else project_keys.parent / "combined"
            run("apk", "--network=no", "--keys-dir", keys, "mkndx", "--sign-key", key,
                "-o", dest / "Packages.adb", *sorted(dest.glob("*.apk")))
        else:
            shutil.copyfile(src / "Packages.adb", dest / "Packages.adb")
    (new / "INDEX_SHA256SUMS").write_text("".join(
        ci.digest(new / arch / "Packages.adb") + "  " + arch + "/Packages.adb\n"
        for arch in ARCHES), "ascii")
    if runtime:
        for name in ("busybox-vm.tsv", "x86_64.tsv", "aarch64.tsv"):
            rows = (locks / name).read_text("ascii")
            (new / name).write_text(replace_revision(rows, version) if name == "x86_64.tsv" else rows, "ascii")
        roots = project_keys.parent / "roots"
        run(IMAGE / "sign-runtime-roots.sh", new, key, roots)
        for arch in ARCHES:
            for entry in (roots / arch).iterdir():
                entry.rename(new / arch / entry.name)
        for lock in new.glob("*.tsv"):
            lock.unlink()


def next_package(linux, current):
    match = re.fullmatch(r"fortis-linux-([0-9]+\.[0-9]+\.[0-9]+)-r([0-9]+)\.apk", current)
    if not match or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", linux):
        raise ValueError("invalid kernel version")
    if tuple(map(int, linux.split("."))) < tuple(map(int, match[1].split("."))):
        raise ValueError("kernel downgrade")
    return int(match[2]) + 1 if linux == match[1] else 0


def prepare(args):
    for field in ("first", "second", "store", "key", "output"):
        setattr(args, field, getattr(args, field).absolute())
    linux = compare(args.first, args.second)
    if args.output.exists() or args.output.is_symlink() or args.base_id == args.runtime_id:
        raise ValueError("use a new output directory and distinct IDs")
    for name in (args.base_id, args.runtime_id):
        snapshot_url(Path(name))
        if (args.store / name).exists() or (args.store / name).is_symlink():
            raise ValueError("invalid or reused snapshot ID")
    locks = IMAGE / "package-locks"
    current, = (n for n in package_filenames(locks / "x86_64.tsv") if n.startswith("fortis-linux-"))
    if current not in package_filenames(locks / "runtime/x86_64.tsv"):
        raise ValueError("current kernel locks disagree")
    revision = next_package(linux, current)
    version = f"{linux}-r{revision}"
    with TemporaryDirectory(dir=args.output.parent) as directory:
        work = Path(directory)
        keys = work / "project"
        keys.mkdir()
        run("openssl", "pkey", "-in", args.key, "-pubout", "-out", keys / "fortis.pub")
        if (keys / "fortis.pub").read_bytes() != PUBLIC.read_bytes():
            raise ValueError("wrong signing key")
        shutil.copytree(IMAGE / "apk-vendor-keys", work / "combined")
        shutil.copyfile(PUBLIC, work / "combined/fortis.pub")
        old = [pinned_snapshot(args.store, config, keys) for config in ci.KERNEL_PINS[:2]]
        run(IMAGE / "kernel/package-kernel.sh", args.first, str(revision), work, args.key)
        package = work / f"fortis-linux-{version}.apk"
        result = work / "result"
        result.mkdir()
        base, runtime = result / args.base_id, result / args.runtime_id
        for previous, target in zip(old, (base, runtime)):
            stage(previous, target, package, version, args.key, keys, target == runtime)
        pins = generate(args.first, base, runtime)
        (result / "pins.patch").write_text("".join(patch(pins)), "ascii")
        result.rename(args.output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("first", "second", "store", "key", "output"):
        parser.add_argument(argument, type=Path)
    parser.add_argument("base_id")
    parser.add_argument("runtime_id")
    options = parser.parse_args()
    if os.getuid() != 0:
        parser.error("run inside the offline Linux signing container")
    prepare(options)
