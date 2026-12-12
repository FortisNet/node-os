#!/usr/bin/env python3
"""Sign a standalone VM and container runtime candidate built from source."""

import argparse
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from tools.build_apk_snapshot import apk
from tools.fetch_sources import ROOT, verify_archive
from tools.package_userspace import write_packages
from tools.stage_apk_snapshot import ARCHITECTURES, package_filenames


IMAGE = ROOT / "image"
LOCKS = IMAGE / "package-locks"


def names(files):
    return {line.split()[0] for path in files for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")}


def rows(path):
    return dict(line.split("\t") for line in path.read_text(encoding="ascii").splitlines())


def pack_busybox(inputs, output, sign_key):
    subprocess.run([IMAGE / "busybox/package-busybox.sh", inputs, "/dev/null", output, sign_key],
                   check=True)
    return rows(output / "packages.tsv")


def verify_profile(snapshot, architecture, versions, selected, work, label):
    lock = work / f"{label}.tsv"
    lock.write_text("".join(f"{name}\t{versions[name]}\n" for name in sorted(selected)), encoding="ascii")
    package_filenames(lock)
    with TemporaryDirectory(prefix=f"fortis-runtime-{label}-") as temporary:
        root = Path(temporary)
        command = [IMAGE / "install-signed-root.sh", snapshot, snapshot / "project.pub",
                   architecture, lock, root]
        keys = snapshot / "legacy-keys"
        if any(keys.glob("*.pub")):
            command.append(keys)
        subprocess.run(command, check=True)
        if (root / "sbin/apk").exists() or (root / "etc/apk/keys").exists():
            raise ValueError(f"{label}: the new root includes host package tools or keys")


def stage(base, inputs, architecture, key, public_key, output):
    staged_arch = base / architecture
    index = staged_arch / "Packages.adb"
    pins = dict(line.split("=", 1) for line in (IMAGE / "apk-snapshot.conf").read_text().splitlines()
                if line and not line.startswith("#"))
    verify_archive({"name": architecture, "sha256": pins[f"{architecture}_index_sha256"]}, index)
    baseline = LOCKS / f"{architecture}.tsv"
    versions = rows(baseline)
    container_names = names([IMAGE / "packages.container"]) - names([IMAGE / "packages.no-apk.remove"])
    if architecture == "x86_64":
        omitted = names(IMAGE / file for file in ("packages.vm-init.remove", "packages.vm-provision.remove",
                        "packages.fortis-layout.remove", "packages.no-apk.remove"))
        vm_names = versions.keys() - omitted
    else:
        vm_names = set()
    selected = container_names | vm_names

    with TemporaryDirectory(prefix=".fortis-runtime-stage-", dir=output.parent) as temporary:
        work = Path(temporary)
        original_keys = work / "original-keys"
        original_keys.mkdir()
        original_project_key = IMAGE / "apk-repository-public.pem"
        shutil.copyfile(original_project_key, original_keys / "fortis-apk.pub")
        apk("--keys-dir", original_keys, "verify", index)
        if vm_names:
            kernel_lock = work / "original-kernel.tsv"
            kernel_lock.write_text(f"fortis-linux\t{versions['fortis-linux']}\n", encoding="ascii")
            # Bind the carried-forward kernel bytes to the original signed index.
            with TemporaryDirectory(prefix="fortis-runtime-original-kernel-") as root:
                subprocess.run([IMAGE / "install-signed-root.sh", base, original_project_key,
                                architecture, kernel_lock, root], check=True)

        candidate = work / "snapshot"
        candidate.mkdir()
        shutil.copyfile(public_key, candidate / "project.pub")
        keys = candidate / "legacy-keys"
        keys.mkdir()
        combined_keys = work / "candidate-keys"
        combined_keys.mkdir()
        shutil.copyfile(public_key, combined_keys / "candidate.pub")
        if architecture == "x86_64":
            shutil.copyfile(original_project_key, keys / "fortis-original.pub")
            shutil.copyfile(original_project_key, combined_keys / "fortis-original.pub")

        libraries = work / "runtime"
        userspace = work / "userspace"
        busybox = work / "busybox"
        write_packages(inputs, architecture, libraries, key, runtime_libraries=True)
        write_packages(inputs, architecture, userspace, key, candidate=True)
        busybox_rows = pack_busybox(inputs / "busybox", busybox, key)
        packages = {name: (directory, version)
                    for directory, inventory in ((libraries, rows(libraries / "packages.tsv")),
                                                 (userspace, rows(userspace / "packages.tsv")),
                                                 (busybox, busybox_rows))
                    for name, version in inventory.items()}
        if architecture == "x86_64":
            packages["fortis-linux"] = (staged_arch, versions["fortis-linux"])
        if missing := selected - packages.keys():
            raise ValueError(f"missing source-built packages: {', '.join(sorted(missing))}")

        repo = candidate / architecture
        repo.mkdir()
        outgoing_lock = candidate / f"{architecture}.tsv"
        with outgoing_lock.open("w", encoding="ascii") as staged_lock:
            for name in sorted(selected):
                directory, version = packages[name]
                filename = f"{name}-{version}.apk"
                source = directory / filename
                apk("--keys-dir", combined_keys, "verify", source)
                shutil.copyfile(source, repo / filename)
                staged_lock.write(f"{name}\t{version}\n")
        if architecture == "x86_64":
            reduced = work / "busybox-vm"
            reduced_rows = pack_busybox(inputs / "busybox-vm", reduced, key)
            if reduced_rows.keys() != rows(LOCKS / "busybox-vm.tsv").keys():
                raise ValueError("the reduced BusyBox profile has an unexpected package inventory")
            with (candidate / "busybox-vm.tsv").open("w", encoding="ascii") as vm_lock:
                for name, version in sorted(reduced_rows.items()):
                    filename = f"{name}-{version}.apk"
                    shutil.copyfile(reduced / filename, repo / filename)
                    vm_lock.write(f"{name}\t{version}\n")

        apk("--keys-dir", combined_keys, "mkndx", "--sign-key", key, "-o",
            repo / "Packages.adb", *sorted(repo.glob("*.apk")))
        keys_for_index = work / "index-key"
        keys_for_index.mkdir()
        shutil.copyfile(public_key, keys_for_index / "candidate.pub")
        apk("--keys-dir", keys_for_index, "verify", repo / "Packages.adb")
        packaged_versions = rows(outgoing_lock)
        verify_profile(candidate, architecture, packaged_versions, container_names, work, "container")
        if vm_names:
            verify_profile(candidate, architecture, packaged_versions, vm_names, work, "vm")
            verify_profile(candidate, architecture, packaged_versions | reduced_rows, vm_names, work, "vm-reduced")
        candidate.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path, help="the pinned signed snapshot used for the Fortis kernel")
    parser.add_argument("inputs", type=Path, help="source build artifacts for this architecture")
    parser.add_argument("architecture", choices=ARCHITECTURES)
    parser.add_argument("signing_key", type=Path)
    parser.add_argument("public_key", type=Path)
    parser.add_argument("output", type=Path, help="new directory for the signed candidate")
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error(f"output already exists: {args.output}")
    try:
        stage(args.base, args.inputs, args.architecture, args.signing_key, args.public_key, args.output)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Runtime snapshot: {error}\n")


if __name__ == "__main__":
    main()
