#!/usr/bin/env python3
"""Exercise the signed APK root installer in Docker without network access."""

from pathlib import Path
import subprocess
import tempfile


REPO = Path(__file__).resolve().parents[1]
APK_IMAGE = "alpine@sha256:71e9b7bae160ba167fa17414401b94cbcdaf3c32feeab9298bd794a2a0614c35"

FIXTURE = r"""
mkdir /trusted /targets /payload /payload/usr /payload/usr/share /payload/usr/share/fortis
mkdir -p /dep/usr/share/fortis
printf 'dependency payload\n' > /dep/usr/share/fortis/dependency
cp /keys/fixture.pub /trusted/fixture.pub

make_package() {
  name=$1
  shift
  apk mkpkg --sign-key /keys/fixture.pem --info "name:$name" --info version:1-r0 \
    --info "arch:$arch" --output "$packages/$name-1-r0.apk" "$@"
}

must_fail() {
  case_name=$1
  expected=$2
  shift 2
  mkdir "/targets/$case_name"
  if /installer "$@" "/targets/$case_name" > /tmp/failed.log 2>&1; then
    echo "$case_name unexpectedly succeeded" >&2
    exit 1
  fi
  grep -F "$expected" /tmp/failed.log || { cat /tmp/failed.log >&2; exit 1; }
}

for arch in x86_64 aarch64; do
  packages=/snapshot/$arch
  mkdir -p "$packages" "/root/$arch"
  printf 'test payload\n' > /payload/usr/share/fortis/fixture
  make_package fixture --files /payload --info depends:dependency
  make_package dependency --files /dep
  apk --keys-dir /trusted mkndx --sign-key /keys/fixture.pem \
    -o "$packages/Packages.adb" "$packages/"*.apk
  printf 'fixture\t1-r0\ndependency\t1-r0\n' > /lock.tsv
  /installer /snapshot /keys/fixture.pub "$arch" /lock.tsv "/root/$arch"
  grep -qx 'test payload' "/root/$arch/usr/share/fortis/fixture"
  grep -qx 'dependency payload' "/root/$arch/usr/share/fortis/dependency"

  must_fail "$arch-wrong-key" 'APK signature verification failed: Packages.adb' \
    /snapshot /keys/wrong.pub "$arch" /lock.tsv
  must_fail "$arch-private-key" 'Expected a PEM file containing one APK public key.' \
    /snapshot /keys/fixture.pem "$arch" /lock.tsv

  printf 'fixture\t1-r1\n' > /missing.tsv
  must_fail "$arch-missing-version" 'Snapshot file is missing or invalid: fixture-1-r1.apk' \
    /snapshot /keys/fixture.pub "$arch" /missing.tsv

  printf 'fixture\t1-r0\n' > /incomplete.tsv
  must_fail "$arch-incomplete-closure" 'dependency-1-r0:' \
    /snapshot /keys/fixture.pub "$arch" /incomplete.tsv

  cp "$packages/fixture-1-r0.apk" /original.apk
  printf 'replacement payload\n' > /payload/usr/share/fortis/fixture
  make_package fixture --files /payload --info depends:dependency
  must_fail "$arch-signed-substitution" 'ADB integrity error' \
    /snapshot /keys/fixture.pub "$arch" /lock.tsv
  mv /original.apk "$packages/fixture-1-r0.apk"

  printf 'broken\n' > "$packages/fixture-1-r0.apk"
  must_fail "$arch-invalid-package" 'APK signature verification failed: fixture-1-r0.apk' \
    /snapshot /keys/fixture.pub "$arch" /lock.tsv
  printf 'broken\n' > "$packages/Packages.adb"
  must_fail "$arch-invalid-index" 'APK signature verification failed: Packages.adb' \
    /snapshot /keys/fixture.pub "$arch" /lock.tsv
done
"""


def main():
    with tempfile.TemporaryDirectory(prefix="fortis-apk-test-") as keys:
        for name in ("fixture", "wrong"):
            private_key = Path(keys) / f"{name}.pem"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                 "rsa_keygen_bits:2048", "-out", private_key],
                check=True, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "pkey", "-in", private_key, "-pubout",
                 "-out", Path(keys) / f"{name}.pub"],
                check=True,
            )
        subprocess.run(
            ["docker", "run", "--rm", "--network", "none",
             "-v", f"{keys}:/keys:ro",
             "-v", f"{REPO / 'image/install-signed-root.sh'}:/installer:ro",
             APK_IMAGE, "sh", "-euc", FIXTURE],
            check=True,
        )


if __name__ == "__main__":
    main()
