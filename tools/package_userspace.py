"""Package the verified source-built userspace for offline APK signing."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from tools.fetch_sources import ROOT, load_sources, verify_archive


EPOCH = 1796039728
ARTIFACTS = {
    "musl": "musl.tar",
    "crun": "crun",
    "nftables": "netfilter.tar",
    "wireguard-tools": "wg",
    "e2fsprogs": "e2fsprogs.tar",
    "openssh": "openssh.tar",
    "limine": "limine.tar",
}
PROVENANCE_PINS = {
    "musl": {"source_sha256=": "musl", "aports_sha256=": "alpine-aports"},
    "crun": {"source_sha256=": "crun"},
    "nftables": {"source.tar": "nftables", "libmnl.tar.bz2": "libmnl", "libnftnl.tar.xz": "libnftnl"},
    "wireguard-tools": {"source_sha256=": "wireguard-tools"},
    "e2fsprogs": {"source_sha256=": "e2fsprogs"},
    "openssh": {"source.tar": "openssh", "aports.tar.gz": "alpine-aports"},
    "limine": {"source_sha256=": "limine"},
}


def unpack_component(component, inputs, work, pins):
    directory = inputs / component
    filename = ARTIFACTS[component]
    provenance = ("netfilter" if component == "nftables" else component) + ".provenance"
    entries = {}
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-zA-Z0-9._-]+)", line)
        if not match or match[2] in entries:
            raise ValueError(f"{component}: malformed artifact checksum")
        entries[match[2]] = match[1]
    if entries.keys() != {filename, provenance}:
        raise ValueError(f"{component}: unexpected artifact inventory")
    for artifact, digest in entries.items():
        verify_archive({"name": component, "sha256": digest}, directory / artifact)
    evidence = (directory / provenance).read_text(encoding="ascii").splitlines()
    for field, pin in PROVENANCE_PINS[component].items():
        digest = pins[pin]["sha256"]
        record = field + digest if field.endswith("=") else f"{digest}  {field}"
        if record not in evidence:
            raise ValueError(f"{component}: provenance does not match the {pin} source pin")

    unpacked = work / component
    unpacked.mkdir()
    if filename.endswith(".tar"):
        with tarfile.open(directory / filename) as archive:
            archive.extractall(unpacked, filter="data")
    else:
        shutil.copy2(directory / filename, unpacked / filename)
    shutil.copyfile(directory / provenance, unpacked / provenance)
    return unpacked


def copy_payload(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.is_symlink():
        target.symlink_to(source.readlink())
    else:
        shutil.copy2(source, target)


def elf_metadata(root, architecture):
    dependencies = set()
    provides = {}
    machine = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}[architecture]
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as contents:
            header = contents.read(4)
        if header != b"\x7fELF":
            continue
        result = subprocess.run(["readelf", "-h", "-d", path], check=True, capture_output=True, text=True,
                                env={**os.environ, "LC_ALL": "C"})
        if not re.search(rf"^\s*Machine:\s*{re.escape(machine)}\s*$", result.stdout, re.MULTILINE):
            raise ValueError(f"unexpected ELF architecture: {path.relative_to(root)}")
        dependencies.update(f"so:{value}" for value in re.findall(r"\(NEEDED\).*?\[([^]]+)\]", result.stdout))
        for soname in re.findall(r"\(SONAME\).*?\[([^]]+)\]", result.stdout):
            provides[f"so:{soname}"] = path.name.split(".so.", 1)[1]
    return dependencies - provides.keys(), [f"{name}={version}" for name, version in provides.items()]


def write_packages(inputs, architecture, output, signing_key):
    pins = load_sources(ROOT / "image/sources.json")
    with TemporaryDirectory(prefix=".userspace-apks-", dir=output.parent) as temporary:
        work = Path(temporary)
        packages = work / "packages"
        packages.mkdir()
        artifacts = {name: unpack_component(name, inputs, work, pins) for name in ARTIFACTS}
        rows = []

        def emit(name, component, files, extra_depends=(), extra_provides=(), directories=()):
            source_pin = name if name in {"libmnl", "libnftnl"} else component
            upstream = pins[source_pin]["version"]
            version = re.sub(r"(?<=\d)p(?=\d)", "_p", upstream) + "-r100"
            source = artifacts[component]
            with TemporaryDirectory(dir=work) as payload:
                root = Path(payload)
                root.chmod(0o755)
                for entry in files:
                    old, new = (entry, entry) if isinstance(entry, str) else entry
                    copy_payload(source / old, root / new)
                for directory, mode in directories:
                    path = root / directory
                    path.mkdir(parents=True, exist_ok=True)
                    path.chmod(mode)
                provenance = ("netfilter" if component == "nftables" else component) + ".provenance"
                copy_payload(source / provenance, root / f"usr/share/fortis/provenance/{name}")
                dependencies, provides = elf_metadata(root, architecture)
                for path in [root, *root.rglob("*")]:
                    os.utime(path, (EPOCH, EPOCH), follow_symlinks=False)
                metadata = {
                    "name": name,
                    "version": version,
                    "arch": architecture,
                    "license": pins[source_pin]["license"],
                    "origin": component,
                    "build-time": str(EPOCH),
                    "depends": " ".join(sorted(dependencies | set(extra_depends))),
                    "provides": " ".join(sorted([*provides, *extra_provides])),
                }
                command = ["apk", "--network=no", "mkpkg", "--files", root,
                           "--output", packages / f"{name}-{version}.apk"]
                for key, value in metadata.items():
                    if value:
                        command.extend(["--info", f"{key}:{value}"])
                if signing_key is not None:
                    command.extend(["--sign-key", signing_key])
                subprocess.run(command, check=True, env={**os.environ, "APK_CONFIG": "/dev/null", "LC_ALL": "C"})
            rows.append(f"{name}\t{version}\n")

        libc = f"so:libc.musl-{architecture}.so.1=1"
        emit("musl", "musl", [f"lib/ld-musl-{architecture}.so.1", f"lib/libc.musl-{architecture}.so.1"],
             extra_provides=[libc])
        emit("crun", "crun", [("crun", "usr/bin/crun")], extra_provides=["oci-runtime"])
        emit("wireguard-tools-wg", "wireguard-tools", [("wg", "usr/bin/wg")])

        def libraries(component, *names):
            source = artifacts[component]
            return [path.relative_to(source).as_posix() for name in names
                    for path in sorted((source / "usr/lib").glob(f"{name}.so.*"))]

        emit("libmnl", "nftables", libraries("nftables", "libmnl"))
        emit("libnftnl", "nftables", libraries("nftables", "libnftnl"))
        examples = sorted(artifacts["nftables"].glob("usr/share/nftables/*.nft"))
        emit("nftables", "nftables",
             ["usr/sbin/nft", *libraries("nftables", "libnftables"),
              ("usr/etc/nftables/osf/pf.os", "usr/share/nftables/osf/pf.os"),
              *(p.relative_to(artifacts["nftables"]).as_posix() for p in examples)],
             directories=[("etc/nftables.d", 0o755), ("var/lib/nftables", 0o750)])

        emit("libcom_err", "e2fsprogs", libraries("e2fsprogs", "libcom_err"))
        emit("e2fsprogs-libs", "e2fsprogs", libraries("e2fsprogs", "libe2p", "libext2fs", "libss"))
        ext_tools = "e2fsck fsck.ext2 fsck.ext3 fsck.ext4 mke2fs mkfs.ext2 mkfs.ext3 mkfs.ext4".split()
        emit("e2fsprogs", "e2fsprogs", ["etc/e2scrub.conf", "etc/mke2fs.conf",
             *((f"usr/sbin/{name}", f"sbin/{name}") for name in ext_tools)])
        extra_tools = ("badblocks debugfs dumpe2fs e2freefrag e2image e2label e2scrub "
                       "e2scrub_all e2undo e4crypt e4defrag filefrag logsave mklost+found resize2fs tune2fs").split()
        emit("e2fsprogs-extra", "e2fsprogs", ["usr/lib/e2initrd_helper", "usr/sbin/e2mmpstatus",
             *((f"usr/bin/{name}", f"bin/{name}") for name in ("chattr", "lsattr")),
             *(f"usr/sbin/{name}" for name in extra_tools)], extra_depends=["e2fsprogs", "/bin/sh"])

        emit("openssh-keygen", "openssh", ["usr/bin/ssh-keygen"])
        emit("openssh-server", "openssh", ["usr/sbin/sshd", "usr/lib/ssh/sshd-auth", "usr/lib/ssh/sshd-session"],
             extra_depends=["openssh-keygen", "openssh-server-common", "/bin/sh"],
             directories=[("var/empty", 0o555)])
        limine = ["usr/bin/limine"]
        if architecture == "x86_64":
            limine.extend(["usr/share/limine/BOOTX64.EFI", "usr/share/limine/limine-bios.sys"])
        emit("fortis-limine", "limine", limine)
        (packages / "packages.tsv").write_text("".join(sorted(rows)), encoding="ascii")
        packages.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, help="directory with one artifact directory per component")
    parser.add_argument("architecture", choices=("x86_64", "aarch64"))
    parser.add_argument("output", type=Path, help="new output directory under an existing parent")
    parser.add_argument("--sign-key", type=Path, help="maintainer's signing key for an offline run")
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error(f"output already exists: {args.output}")
    try:
        write_packages(args.inputs, args.architecture, args.output, args.sign_key)
    except (ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Userspace packaging: {error}\n")


if __name__ == "__main__":
    main()
