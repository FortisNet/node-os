"""Stage an explicitly pinned, signed x86-64 gateway into a private VM build directory."""
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile


# A package holds exactly one of these sets. The second adds the notices and
# source revisions that the FortisWire workflow records for a gateway that
# verifies FortisAuth devices. The third adds the registration agent.
GATEWAY = frozenset({"fortis-link", "fortiswired", "OpenSSL-LICENSE.txt"})
REVISIONS = frozenset({"REVISION", "FORTISAUTH_REVISION", "NODE_REVISION", "NODE_OS_REVISION"})
GATEWAY_FORTISAUTH = GATEWAY | {
    "REVISION", "FORTISAUTH_REVISION", "FortisAuth-LICENSE.txt",
    "SQIsign-LICENSE.txt", "SQIsign-NOTICE.txt", "libaegis-LICENSE.txt"}
GATEWAY_REGISTRATION = GATEWAY_FORTISAUTH | REVISIONS | {"fortis-register"}
LAYOUTS = (GATEWAY, GATEWAY_FORTISAUTH, GATEWAY_REGISTRATION)


def require(value):
    if not value:
        raise ValueError("invalid FortisWire release")


def validate_static(binary):
    require(len(binary) >= 64)
    require(binary[:7] == b"\x7fELF\x02\x01\x01" and binary[18:20] == b"\x3e\0")
    offset, = struct.unpack_from("<Q", binary, 32)
    size, count = struct.unpack_from("<HH", binary, 54)
    require(size == 56 and count and offset + count * size <= len(binary))
    kinds = {struct.unpack_from("<I", binary, offset + i * size)[0] for i in range(count)}
    require(1 in kinds and 3 not in kinds)


def stage(source, destination, digest, key):
    manifest = (source / "SHA256SUMS").read_bytes()
    require(hashlib.sha256(manifest).hexdigest() == digest)
    signature = (source / "SHA256SUMS.sig").read_bytes()
    with tempfile.NamedTemporaryFile() as snapshot:
        snapshot.write(signature)
        snapshot.flush()
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", key, "-signature", snapshot.name],
                       input=manifest, check=True)
    files = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9._-]+)", line)
        require(match and match[2] in GATEWAY_REGISTRATION and match[2] not in files)
        name = match[2]
        data = (source / name).read_bytes()
        require(data and hashlib.sha256(data).hexdigest() == match[1])
        files[name] = data
    require(set(files) in LAYOUTS)
    programs = files.keys() & {"fortiswired", "fortis-register"}
    for name in REVISIONS & files.keys():
        require(re.fullmatch(rb"[0-9a-f]{40}\n", files[name]))
    for name in programs:
        validate_static(files[name])
    destination.mkdir(mode=0o700)
    for name in files.keys() - {"fortis-link"}:
        (destination / name).write_bytes(files[name])
    for name in programs:
        (destination / name).chmod(0o755)
    (destination / "SHA256SUMS").write_bytes(manifest)
    (destination / "SHA256SUMS.sig").write_bytes(signature)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: stage-fortiswire.py PACKAGE NEW_DIRECTORY PINNED_MANIFEST_SHA256")
    stage(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(__file__).with_name("release-public.pem"))
