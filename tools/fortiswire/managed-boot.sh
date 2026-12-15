#!/bin/sh
# Two offline boots on the same disposable filesystem, with real PID 1.
set -eu
test "$#" = 3 || { echo 'usage: managed-boot.sh KERNEL SIGNED_VM_REDUCED_ROOT_TAR_GZ STATIC_X86_PACKAGE' >&2; exit 2; }
kernel=$(cd "$1" && pwd)
root=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
test -f "$root"
pkg=$(cd "$3" && pwd)
cd "$(dirname "$0")/../.."
python3 -B tools/ci_build.py verify-kernel "$kernel"
test "$(shasum -a 256 "$root" | cut -d' ' -f1)" = "$(sed -n 's/^x86_64_vm-reduced_sha256=//p' image/runtime-rootfs.conf)"
openssl dgst -sha256 -verify image/apk-repository-public.pem -signature "$root.sig" "$root"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base=$PWD
cp image/stage-fortiswire.py tools/fortiswire/managed-guest "$tmp/"
mkdir "$tmp/package"
cp "$pkg"/fortiswired "$pkg"/fortis-link "$pkg"/SHA256SUMS "$pkg"/OpenSSL-LICENSE.txt "$tmp/package/"
(
  cd "$tmp"
  # No production signing material enters the test.
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out fixture.key
  openssl pkey -in fixture.key -pubout -out release-public.pem
  openssl dgst -sha256 -sign fixture.key -out package/SHA256SUMS.sig package/SHA256SUMS
  digest=$(shasum -a 256 package/SHA256SUMS | cut -d' ' -f1)
  python3 -B stage-fortiswire.py package signed "$digest"
  printf x >>package/fortiswired
  if python3 -B stage-fortiswire.py package invalid "$digest" 2>/dev/null; then exit 1; fi
  sh "$base/../fortiswire/vpn/tests/credentials.sh"
  for name in client alternate; do
    openssl x509 -in "$name.pem" -outform DER -out cert.der
    hash=$(shasum -a 256 cert.der | cut -d' ' -f1)
    target=replacement
    if test "$name" = client; then echo "$hash" >id; target=grant; fi
    { echo "grant 1 $hash"; cat "$name.pem"; } >"$target"
  done
  rm fixture.key ca.key
  case "${FW_ROAM_TEST:-0}" in
    0) echo 'exit 10.10.0.1 10.10.0.2' >gateway.conf ;;
    dynamic) echo 'exit 10.10.0.1 roam' >gateway.conf ;;
    *) exit 2 ;;
  esac
  python3 -B "$base/tools/fortiswire/gateway_policy.py" gateway.conf eth0 >policy.nft
)
docker run --rm --network none --platform linux/amd64 -v "$PWD/image/kernel:/src:ro" -v "$tmp:/out" \
  fortis-node-native-build:local-x86_64 sh -ec '
    g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -static-pie -fstack-protector-strong \
      -Wl,-z,relro,-z,now -s /src/fortis-init.cpp -o /out/fortis-init'
docker run --rm --network none -v "$tmp:/out" -v "$root:/root.tar:ro" -v "$PWD/image:/image:ro" \
  fortis-disk-tools:qa-arm64 sh -ec '
    mkdir /tmp/r
    cd /tmp/r
    tar xzf /root.tar
    sh /image/prepare-fortis-layout.sh /tmp/r
    test ! -e usr/bin/wg
    sh /image/link-busybox-applets.sh /tmp/r
    d=var/lib/fortis/fortiswire
    bin=usr/libexec/fortis
    mkdir -p "$bin" "$d" test dev proc sys var/log etc/fortis/firewall.d
    chmod 711 "$d"
    cp /out/ca.pem /out/server.pem /out/server.key /out/gateway.conf "$d/"
    chmod 600 "$d/server.key"
    cp /out/id /out/grant /out/replacement test/
    cp /image/files/nftables.nft etc/
    cp /out/policy.nft etc/fortis/firewall.d/managed.nft
    cp /out/signed/fortiswired /out/fortis-init "$bin/"
    cp /out/managed-guest "$bin/run-native-service.sh"
    cat >"$bin/vm-start.sh" <<EOF
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
ip link set lo up
ip addr add 10.10.0.1/32 dev lo
nft -f /etc/nftables.nft
EOF
    chmod 755 "$bin/fortis-init" "$bin/fortiswired" "$bin/run-native-service.sh" "$bin/vm-start.sh"
    truncate -s 280M /out/test.raw
    mkfs.ext4 -q -F -d /tmp/r /out/test.raw'
for result in REVOKED RECOVERED; do
  docker run --rm --network none -v "$kernel/bzImage:/kernel:ro" -v "$tmp/test.raw:/test.raw" \
    fortis-compat-qemu-boot:latest timeout 120 qemu-system-x86_64 -machine q35 -cpu max -smp 2 -m 768 \
    -nic none -nographic -no-reboot -kernel /kernel -drive file=/test.raw,format=raw,if=virtio \
    -append 'root=/dev/vda rw console=ttyS0 init=/usr/libexec/fortis/fortis-init panic=1' \
    >"$tmp/boot.log" 2>&1 || { tail -30 "$tmp/boot.log"; exit 1; }
  grep "MANAGED-$result" "$tmp/boot.log" || { tail -30 "$tmp/boot.log"; exit 1; }
done
