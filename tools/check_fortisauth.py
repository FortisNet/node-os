"""Offline verification of the FortisAuth source pin. Optionally compare an upstream Git checkout."""
import hashlib
import pathlib
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parents[1]
package = root / "third_party/fortisauth"
upstream = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else None
revision = (package / "REVISION").read_text().strip()
digest = hashlib.sha256()
for path in sorted(package.rglob("*")):
    if path.is_symlink():
        sys.exit("FortisAuth symlinks are not allowed")
    if not path.is_file():
        continue
    name = path.relative_to(package).as_posix()
    data = path.read_bytes()
    digest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    if upstream and name != "REVISION":
        original = subprocess.check_output(["git", "show", revision + ":" + name], cwd=upstream)
        if data != original:
            sys.exit("FortisAuth source mismatch: " + name)
if digest.hexdigest() != "e78b12994a2e47724df3084d1286182ae6a41133afd25160a4a40d683c597460":
    sys.exit("FortisAuth package differs from its reviewed pin")
if (package / "src/fortis_mbedtls_config.h").read_bytes() != (root / "lib/fortis_mbedtls_config.h").read_bytes():
    sys.exit("FortisAuth Mbed TLS configuration mismatch")
print("Verified FortisAuth", revision)
