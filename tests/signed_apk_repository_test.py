#!/usr/bin/env python3
"""Exercise the signed APK root installer in Docker without network access."""

from pathlib import Path
import subprocess
import tempfile


REPO = Path(__file__).resolve().parents[1]

FIXTURE = r"""
mkdir /trusted /vendor /vendor-root /targets /payload /payload/usr /payload/usr/share /payload/usr/share/fortis
mkdir -p /dep/usr/share/fortis
printf 'dependency payload\n' > /dep/usr/share/fortis/dependency
cp /keys/fixture.pub /trusted/fixture.pub
cp /keys/wrong.pub /vendor/wrong.pub

make_package() {
  name=$1
  shift
  apk mkpkg --sign-key /keys/fixture.pem --info "name:$name" --info version:1-r0 \
    --output "$packages/$name-1-r0.apk" "$@"
}

must_fail() {
  case_name=$1
  expected=$2
  shift 2
  mkdir "/targets/$case_name"
  repository=$1 public_key=$2 target_arch=$3 packages_lock=$4
  shift 4
  if /installer "$repository" "$public_key" "$target_arch" "$packages_lock"       "/targets/$case_name" "$@" > /tmp/failed.log 2>&1; then
    echo "$case_name unexpectedly succeeded" >&2
    exit 1
  fi
  grep -F "$expected" /tmp/failed.log || { cat /tmp/failed.log >&2; exit 1; }
}

for arch in x86_64 aarch64; do
  packages=/snapshot/$arch
  mkdir -p "$packages" "/root/$arch" "/vendor-index/$arch"
  printf 'test payload\n' > /payload/usr/share/fortis/fixture
  make_package fixture --info "arch:$arch" --files /payload --info depends:dependency
  make_package dependency --info arch:noarch --files /dep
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
  make_package fixture --info "arch:$arch" --files /payload --info depends:dependency
  must_fail "$arch-signed-substitution" 'ADB integrity error' \
    /snapshot /keys/fixture.pub "$arch" /lock.tsv
  mv /original.apk "$packages/fixture-1-r0.apk"

  printf 'broken\n' > "$packages/fixture-1-r0.apk"
  must_fail "$arch-invalid-package" 'APK signature verification failed: fixture-1-r0.apk' \
    /snapshot /keys/fixture.pub "$arch" /lock.tsv
  printf 'broken\n' > "$packages/Packages.adb"
  must_fail "$arch-invalid-index" 'APK signature verification failed: Packages.adb' \
    /snapshot /keys/fixture.pub "$arch" /lock.tsv

  vendor_repo=/vendor-index/$arch
  apk mkpkg --sign-key /keys/wrong.pem --info name:vendor --info version:1-r0 \
    --info arch:noarch --files /dep --output "$vendor_repo/vendor-1-r0.apk"
  apk --keys-dir /vendor mkndx --sign-key /keys/fixture.pem \
    -o "$vendor_repo/Packages.adb" "$vendor_repo/vendor-1-r0.apk"
  printf 'vendor\t1-r0\n' >/vendor.tsv
  mkdir "/vendor-root/$arch"
  /installer /vendor-index /keys/fixture.pub "$arch" /vendor.tsv "/vendor-root/$arch" /vendor
  grep -qx 'dependency payload' "/vendor-root/$arch/usr/share/fortis/dependency"
  apk --keys-dir /vendor mkndx --sign-key /keys/wrong.pem \
    -o "$vendor_repo/Packages.adb" "$vendor_repo/vendor-1-r0.apk"
  must_fail "$arch-vendor-index" 'APK signature verification failed: Packages.adb' \
    /vendor-index /keys/fixture.pub "$arch" /vendor.tsv /vendor
done

mkdir -p /artifact /unsigned-first /unsigned-second /kernel-snapshot/x86_64 /kernel-root
printf 'fixture kernel\n' > /artifact/bzImage
printf '6.18.66-fortis\n' > /artifact/kernel.release
printf 'fixture provenance\n' > /artifact/kernel.provenance
(cd /artifact; sha256sum bzImage kernel.release kernel.provenance > SHA256SUMS)
/kernel-packager /artifact 0 /unsigned-first
touch -t 200001010000 /artifact/*
/kernel-packager /artifact 0 /unsigned-second
cmp /unsigned-first/fortis-linux-6.18.66-r0.apk /unsigned-second/fortis-linux-6.18.66-r0.apk
/kernel-packager /artifact 0 /kernel-snapshot/x86_64 /keys/fixture.pem > /kernel-lock.tsv
apk --keys-dir /trusted mkndx --sign-key /keys/fixture.pem \
  -o /kernel-snapshot/x86_64/Packages.adb /kernel-snapshot/x86_64/fortis-linux-6.18.66-r0.apk
/installer /kernel-snapshot /keys/fixture.pub x86_64 /kernel-lock.tsv /kernel-root
(cd /kernel-root/usr/lib/fortis/kernel; sha256sum -c SHA256SUMS)

printf 'damaged kernel\n' > /artifact/bzImage
mkdir /bad-output
if /kernel-packager /artifact 0 /bad-output; then
  echo "Kernel packaging accepted a damaged input" >&2
  exit 1
fi
test -z "$(ls -A /bad-output)"
"""


def main():
    with (REPO / "image/kernel/Dockerfile.disk").open("rb") as dockerfile:
        apk_image = subprocess.check_output(["docker", "build", "-q", "-"], stdin=dockerfile, text=True).strip()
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
             "-v", f"{REPO / 'image/kernel/package-kernel.sh'}:/kernel-packager:ro",
             apk_image, "sh", "-euc", FIXTURE],
            check=True,
        )


if __name__ == "__main__":
    main()
