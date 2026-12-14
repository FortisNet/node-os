"""Stage an explicitly pinned, signed x86-64 gateway into a private VM build directory."""
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile


def require(value):
    if not value:
        raise ValueError("invalid FortisWire release")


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
        match = re.fullmatch(r"([a-f0-9]{64})  (fortis-link|fortiswired|OpenSSL-LICENSE\.txt)", line)
        require(match and match[2] not in files)
        name = match[2]
        data = (source / name).read_bytes()
        require(data and hashlib.sha256(data).hexdigest() == match[1])
        files[name] = data
    require(len(files) == 3)
    binary = files["fortiswired"]
    require(binary[:7] == b"\x7fELF\x02\x01\x01" and binary[18:20] == b"\x3e\0")
    offset, = struct.unpack_from("<Q", binary, 32)
    size, count = struct.unpack_from("<HH", binary, 54)
    require(size == 56 and count and offset + count * size <= len(binary))
    kinds = {struct.unpack_from("<I", binary, offset + i * size)[0] for i in range(count)}
    require(1 in kinds and 3 not in kinds)
    destination.mkdir(mode=0o700)
    for name in ("fortiswired", "OpenSSL-LICENSE.txt"):
        (destination / name).write_bytes(files[name])
    (destination / "fortiswired").chmod(0o755)
    (destination / "SHA256SUMS").write_bytes(manifest)
    (destination / "SHA256SUMS.sig").write_bytes(signature)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: stage-fortiswire.py PACKAGE NEW_DIRECTORY PINNED_MANIFEST_SHA256")
    stage(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(__file__).with_name("release-public.pem"))
