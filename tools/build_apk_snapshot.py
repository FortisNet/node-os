"""Sign one architecture of a Node OS APK snapshot with an offline key."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from tools.ci_build import verify_kernel
from tools.fetch_sources import ROOT, verify_archive
from tools.package_userspace import write_packages
from tools.stage_apk_snapshot import ARCHITECTURES, package_filenames


LOCKS = ROOT / "image/package-locks"


def apk(*args):
    subprocess.run(["apk", "--network=no", *args], check=True,
                   env={**os.environ, "APK_CONFIG": "/dev/null", "LC_ALL": "C"})


def kernel_revision(locks, release):
    """Require the verified VM release and the APK lock to agree before signing."""
    version = re.fullmatch(r"([0-9]+[.][0-9]+[.][0-9]+)-fortis", release)
    if version:
        pattern = rf"fortis-linux-{re.escape(version[1])}-r([0-9]+)[.]apk"
        for filename in locks:
            match = re.fullmatch(pattern, filename)
            if match:
                return match[1]
    raise ValueError("verified kernel release does not match the package lock")


def build_snapshot(architecture, inputs, vendor, aports, vendor_keys, signing_key, public_key, output,
                   vm_busybox=None):
    locks = package_filenames(LOCKS / f"{architecture}.tsv")
    if architecture == "x86_64":
        # Reject a stale kernel before signing any package for this snapshot.
        revision = kernel_revision(locks, verify_kernel(ROOT, inputs / "linux"))
    if vm_busybox is not None and architecture != "x86_64":
        raise ValueError("the reduced BusyBox package is for the x86_64 VM")
    vendor_keys = vendor_keys.resolve()
    if not vendor_keys.is_dir() or not signing_key.is_file() or not public_key.is_file():
        raise ValueError("the vendor keys, signing key and public verification key are required")

    with TemporaryDirectory(prefix=".fortis-apk-snapshot-", dir=output.parent) as temporary:
        work = Path(temporary)
        repo = work / "packages" / architecture
        repo.mkdir(parents=True)
        project_keys = work / "project-keys"
        project_keys.mkdir()
        shutil.copyfile(public_key, project_keys / "fortis-apk.pub")
        index_keys = work / "index-keys"
        shutil.copytree(vendor_keys, index_keys)
        if (index_keys / "fortis-apk.pub").exists():
            raise ValueError("vendor key conflicts with the project key filename")
        shutil.copyfile(public_key, index_keys / "fortis-apk.pub")

        vendor_names = []
        for line in (LOCKS / f"{architecture}.vendor.tsv").read_text(encoding="ascii").splitlines():
            name, version, digest, _ = line.split("\t")
            filename = f"{name}-{version}.apk"
            if filename not in locks or not re.fullmatch(r"[0-9a-f]{64}", digest) or filename in vendor_names:
                raise ValueError(f"unexpected vendor package pin: {filename}")
            source = vendor / filename
            verify_archive({"name": name, "sha256": digest}, source)
            shutil.copyfile(source, repo / filename)
            vendor_names.append(filename)
        apk("--keys-dir", vendor_keys, "verify", *(repo / name for name in vendor_names))

        new = [work / "userspace", work / "busybox"]
        write_packages(inputs, architecture, new[0], signing_key)
        subprocess.run([ROOT / "image/busybox/package-busybox.sh",
                        inputs / "busybox", aports, new[1], signing_key], check=True)
        if architecture == "aarch64":
            # The aarch64 deliverable is a container and has no bootloader.
            limine, = new[0].glob("fortis-limine-*.apk")
            limine.unlink()
        else:
            subprocess.run([ROOT / "image/kernel/package-kernel.sh",
                            inputs / "linux", revision, repo, signing_key], check=True)
        for directory in new:
            for package in directory.glob("*.apk"):
                with package.open("rb") as source, (repo / package.name).open("xb") as target:
                    shutil.copyfileobj(source, target)

        if vm_busybox is not None:
            vr = work / "busybox-vm"
            vm_locks = package_filenames(LOCKS / "busybox-vm.tsv")
            subprocess.run([ROOT / "image/busybox/package-busybox.sh",
                            vm_busybox, aports, vr, signing_key], check=True)
            if sorted(package.name for package in vr.glob("*.apk")) != sorted(vm_locks):
                raise ValueError("the reduced BusyBox artifacts do not match the VM lock")
            for name in vm_locks:
                with (vr / name).open("rb") as source, (repo / name).open("xb") as target:
                    shutil.copyfileobj(source, target)
            locks.extend(vm_locks)

        if sorted(package.name for package in repo.iterdir()) != sorted(locks):
            raise ValueError("the set of built and vendored packages differs from the architecture lock")
        apk("--keys-dir", project_keys, "verify", *(repo / name for name in locks if name not in vendor_names))
        apk("--keys-dir", index_keys, "mkndx", "--sign-key", signing_key,
            "-o", repo / "Packages.adb", *(repo / name for name in sorted(locks)))
        apk("--keys-dir", project_keys, "verify", repo / "Packages.adb")
        repo.parent.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("architecture", choices=ARCHITECTURES)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("vendor", type=Path, help="directory of the locked vendor APK files")
    parser.add_argument("aports", type=Path, help="pinned aports source archive used to build BusyBox")
    parser.add_argument("vendor_keys", type=Path)
    parser.add_argument("signing_key", type=Path)
    parser.add_argument("public_key", type=Path)
    parser.add_argument("output", type=Path, help="new snapshot directory under an existing parent")
    parser.add_argument("--vm-busybox", type=Path, help="also include the verified reduced x86_64 BusyBox")
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error(f"output already exists: {args.output}")
    try:
        build_snapshot(args.architecture, args.inputs, args.vendor, args.aports,
                       args.vendor_keys, args.signing_key, args.public_key, args.output, args.vm_busybox)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"APK snapshot: {error.cmd[0]} exited with status {error.returncode}.\n")
    except (ValueError, OSError) as error:
        parser.exit(1, f"APK snapshot: {error}\n")


if __name__ == "__main__":
    main()
