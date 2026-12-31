"""Package the verified source-built userspace for offline APK signing."""

import argparse
import hashlib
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
    "e2fsprogs": "e2fsprogs.tar",
    "openssh": "openssh.tar",
    "limine": "limine.tar",
}
RUNTIME_LIBRARY_ARTIFACTS = {
    "doas": "doas.tar",
    "ncurses": "ncurses.tar",
    "gmp": "gmp.tar",
    "jansson": "jansson.tar",
    "json-c": "json-c.tar",
    "libcap": "libcap.tar",
    "libeconf": "libeconf.tar",
    "libseccomp": "libseccomp.tar",
    "ca-certificates-bundle": "ca-certificates-bundle.tar",
    "openssl": "openssl.tar",
    "util-linux": "util-linux.tar",
    "zlib": "zlib.tar",
}
VM_RUNTIME_ARTIFACTS = {
    "chrony": "chrony.tar",
    "dhcpcd": "dhcpcd.tar",
    "dosfstools": "dosfstools.tar",
    "nvme-cli": "nvme-cli.tar",
    "openssh": "openssh.tar",
}
PROVENANCE_PINS = {
    "musl": {"source_sha256=": "musl"},
    "crun": {"source_sha256=": "crun"},
    "nftables": {"source.tar": "nftables", "libmnl.tar.bz2": "libmnl", "libnftnl.tar.xz": "libnftnl"},
    "e2fsprogs": {"source_sha256=": "e2fsprogs"},
    "openssh": {},
    "limine": {"source_sha256=": "limine"},
    "chrony": {"source_sha256=": "chrony"},
    "dhcpcd": {"source_sha256=": "dhcpcd"},
    "dosfstools": {"source_sha256=": "dosfstools"},
    "nvme-cli": {"source_sha256=": "nvme-cli", "libnvme.tar.gz": "libnvme"},
    "ca-certificates-bundle": {"source_sha256=": "ca-certificates-bundle"},
    "doas": {"source_sha256=": "doas"},
    "ncurses": {"source_sha256=": "ncurses", "readline.tar.gz": "readline",
                **{f"readline83-{n}": f"readline-patch-{n}" for n in ("001", "002", "003")}},
    "gmp": {"source_sha256=": "gmp"},
    "jansson": {"source_sha256=": "jansson"},
    "json-c": {"source_sha256=": "json-c"},
    "libcap": {"source_sha256=": "libcap"},
    "libeconf": {"source_sha256=": "libeconf"},
    "libseccomp": {"source_sha256=": "libseccomp"},
    "openssl": {"source_sha256=": "openssl"},
    "util-linux": {"source_sha256=": "util-linux"},
    "zlib": {"source_sha256=": "zlib"},
}


def unpack_component(component, inputs, work, pins):
    directory = inputs / component
    filename = (ARTIFACTS | RUNTIME_LIBRARY_ARTIFACTS | VM_RUNTIME_ARTIFACTS)[component]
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

    if component == "openssl":
        patch = ROOT / "image/openssl/CVE-2026-120664.patch"
        if "patch_sha256=" + hashlib.sha256(patch.read_bytes()).hexdigest() not in evidence:
            raise ValueError("openssl: missing or mismatched security backport")

    if component in {"musl", "openssh"}:
        patches = ROOT / "image" / component / "patches"
        patch_names = ["series", *(patches / "series").read_text(encoding="ascii").splitlines()]
        patch_checksums = {f"{hashlib.sha256((patches / name).read_bytes()).hexdigest()}  {name}"
                           for name in patch_names}
        source_digest = pins[component]["sha256"]
        legacy_digest = pins["alpine-aports"]["sha256"]
        legacy_openssh = component == "openssh" and {
            f"{source_digest}  source.tar", f"{legacy_digest}  aports.tar.gz"
        }.issubset(evidence)
        current = patch_checksums | {f"source_sha256={source_digest}"}
        if not current.issubset(evidence) and not legacy_openssh:
            raise ValueError(f"{component}: provenance does not match the pinned patch series")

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


def write_packages(inputs, architecture, output, signing_key, runtime_libraries=False, *, candidate=False, openssl_only=False):
    pins = load_sources(ROOT / "image/sources.json")
    # Use the Linux builder filesystem for payloads. Some host bind mounts
    # are case-insensitive, so extracted terminfo directories 'X' and 'x'
    # would otherwise overwrite one another.
    with (TemporaryDirectory(prefix=".userspace-apks-", dir=output.parent) as temporary,
          TemporaryDirectory(prefix="fortis-package-payloads-") as payloads):
        work = Path(payloads)
        packages = Path(temporary) / "packages"
        packages.mkdir()
        selected = RUNTIME_LIBRARY_ARTIFACTS if runtime_libraries else ARTIFACTS
        if runtime_libraries and architecture == "x86_64":
            selected = selected | VM_RUNTIME_ARTIFACTS
        if candidate and not runtime_libraries and architecture == "aarch64":
            selected = {name: artifact for name, artifact in selected.items()
                        if name not in {"e2fsprogs", "openssh", "limine"}}
        if openssl_only:
            selected = {"openssl": RUNTIME_LIBRARY_ARTIFACTS["openssl"]}
        artifacts = {name: unpack_component(name, inputs, work, pins) for name in selected}
        rows = []

        def emit(name, component, files, extra_depends=(), extra_provides=(), directories=(), modes=()):
            source_pin = name if name in {"libmnl", "libnftnl", "readline", "libnvme"} else component
            if name == "libnvmemi":
                source_pin = "libnvme"
            upstream = pins[source_pin]["version"]
            revision = 101 if component == "openssl" or (candidate and not runtime_libraries) else 100
            version = re.sub(r"(?<=\d)p(?=\d)", "_p", upstream) + f"-r{revision}"
            source = artifacts[component]
            with TemporaryDirectory(dir=work) as payload:
                root = Path(payload)
                root.chmod(0o755)
                for entry in files:
                    old, new = (entry, entry) if isinstance(entry, str) else entry
                    copy_payload(source / old, root / new)
                for path, mode in modes:
                    (root / path).chmod(mode)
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

        def finalize():
            (packages / "packages.tsv").write_text("".join(sorted(rows)), encoding="ascii")
            packages.rename(output)

        def libraries(component, *names):
            source = artifacts[component]
            return [path.relative_to(source).as_posix() for name in names
                    for path in sorted((source / "usr/lib").glob(f"{name}.so.*"))]

        # A security refresh can reuse unrelated signed APKs from the pinned snapshot.
        if runtime_libraries or openssl_only:
            openssl = artifacts["openssl"]
            modules = sorted(path for path in (openssl / "usr/lib/engines-3").glob("*.so")
                             if path.name != "ossltest.so")
            emit("libcrypto3", "openssl", ["usr/lib/libcrypto.so.3",
                 "usr/lib/ossl-modules/legacy.so",
                 "etc/ssl/ct_log_list.cnf", "etc/ssl/ct_log_list.cnf.dist",
                 "etc/ssl/openssl.cnf", "etc/ssl/openssl.cnf.dist",
                 *(path.relative_to(openssl).as_posix() for path in modules)],
                 directories=[("etc/ssl/private", 0o755)])
            emit("libssl3", "openssl", ["usr/lib/libssl.so.3"])
            if openssl_only:
                finalize()
                return

        if runtime_libraries:
            emit("doas", "doas", ["usr/bin/doas", "etc/doas.conf"],
                 directories=[("etc/doas.d", 0o750)], modes=[("usr/bin/doas", 0o4755)])
            ncurses = artifacts["ncurses"]
            terminfo = [path.relative_to(ncurses).as_posix() for path in sorted((ncurses / "etc/terminfo").rglob("*"))
                        if path.is_file() or path.is_symlink()]
            if "etc/terminfo/x/xterm" not in terminfo:
                raise ValueError("ncurses: missing xterm terminal definition")
            emit("ncurses-terminfo-base", "ncurses", terminfo)
            emit("libncursesw", "ncurses", libraries("ncurses", "libncursesw"),
                 extra_depends=["ncurses-terminfo-base"])
            emit("readline", "ncurses", libraries("ncurses", "libreadline"))
            emit("ca-certificates-bundle", "ca-certificates-bundle",
                 ["etc/ssl/cert.pem", "etc/ssl/certs/ca-certificates.crt", "etc/ssl1.1/cert.pem", "etc/ssl1.1/certs"])
            for name in ("libblkid", "libfdisk", "libmount", "libsmartcols", "libuuid"):
                payload = libraries("util-linux", name)
                if not payload:
                    raise ValueError(f"util-linux: missing {name}")
                emit(name, "util-linux", payload)
            emit("mount", "util-linux", ["bin/mount"])
            emit("partx", "util-linux", ["usr/sbin/partx"])
            emit("sfdisk", "util-linux", ["sbin/sfdisk"])
            for name, source, sonames in (
                ("gmp", "gmp", ("libgmp",)),
                ("jansson", "jansson", ("libjansson",)),
                ("json-c", "json-c", ("libjson-c",)),
                ("libcap2", "libcap", ("libcap", "libpsx")),
                ("libeconf", "libeconf", ("libeconf",)),
                ("libseccomp", "libseccomp", ("libseccomp",)),
            ):
                payload = []
                for soname in sonames:
                    files = libraries(source, soname)
                    if not files:
                        raise ValueError(f"{source}: missing {soname}")
                    payload.extend(files)
                emit(name, source, payload)
            zlib = sorted((artifacts["zlib"] / "usr/lib").glob("libz.so.*"))
            if not zlib or not (artifacts["zlib"] / "usr/lib/libz.so.1").is_file():
                raise ValueError("zlib: missing the compression library or SONAME link")
            emit("zlib", "zlib", [p.relative_to(artifacts["zlib"]).as_posix() for p in zlib])
            if architecture == "x86_64":
                emit("chrony", "chrony", ["usr/sbin/chronyd", "usr/bin/chronyc"],
                     extra_depends=["chrony-common"])
                emit("chrony-common", "chrony", ["etc/chrony/chrony.conf", "etc/logrotate.d/chrony"])
                dhcpcd = artifacts["dhcpcd"]
                hooks = sorted((dhcpcd / "usr/lib/dhcpcd/dhcpcd-hooks").glob("*"))
                emit("dhcpcd", "dhcpcd", ["etc/dhcpcd.conf", "sbin/dhcpcd",
                     "usr/lib/dhcpcd/dhcpcd-run-hooks", *(p.relative_to(dhcpcd).as_posix() for p in hooks)])
                dosfstools = artifacts["dosfstools"]
                fat_tools = sorted((dosfstools / "sbin").iterdir())
                emit("dosfstools", "dosfstools", [p.relative_to(dosfstools).as_posix() for p in fat_tools])
                emit("libnvme", "nvme-cli", libraries("nvme-cli", "libnvme"))
                emit("libnvmemi", "nvme-cli", libraries("nvme-cli", "libnvme-mi"))
                emit("nvme-cli", "nvme-cli", ["usr/sbin/nvme"])
                emit("openssh-server-common", "openssh", ["etc/ssh/sshd_config"])
            finalize()
            return

        libc = f"so:libc.musl-{architecture}.so.1=1"
        emit("musl", "musl", [f"lib/ld-musl-{architecture}.so.1", f"lib/libc.musl-{architecture}.so.1"],
             extra_provides=[libc])
        emit("crun", "crun", [("crun", "usr/bin/crun")], extra_provides=["oci-runtime"])

        emit("libmnl", "nftables", libraries("nftables", "libmnl"))
        emit("libnftnl", "nftables", libraries("nftables", "libnftnl"))
        examples = sorted(artifacts["nftables"].glob("usr/share/nftables/*.nft"))
        emit("nftables", "nftables",
             ["usr/sbin/nft", *libraries("nftables", "libnftables"),
              ("usr/etc/nftables/osf/pf.os", "usr/share/nftables/osf/pf.os"),
              *(p.relative_to(artifacts["nftables"]).as_posix() for p in examples)],
             directories=[("etc/nftables.d", 0o755), ("var/lib/nftables", 0o750)])

        if architecture == "x86_64" or not candidate:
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
        finalize()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, help="directory with one artifact directory per component")
    parser.add_argument("architecture", choices=("x86_64", "aarch64"))
    parser.add_argument("output", type=Path, help="new output directory under an existing parent")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--openssl-only", action="store_true", help="rebuild only the two OpenSSL packages")
    scope.add_argument("--runtime-libraries", action="store_true",
                        help="package only the independently built userspace dependency replacements")
    parser.add_argument("--sign-key", type=Path, help="maintainer's signing key for an offline run")
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error(f"output already exists: {args.output}")
    try:
        write_packages(args.inputs, args.architecture, args.output, args.sign_key, args.runtime_libraries,
                       openssl_only=args.openssl_only)
    except (ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Userspace packaging: {error}\n")


if __name__ == "__main__":
    main()
