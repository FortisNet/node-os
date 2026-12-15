#!/bin/sh
# Disposable offline x86_64 kernel integration. No NIC or persistent guest disk.
set -eu
test "$#" = 2 || { echo "usage: sh tools/fortiswire/check.sh kernel-directory trusted-vm-root.tar" >&2; exit 2; }
kernel=$(cd "$1" && pwd)
root=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
test -f "$root"
cd "$(dirname "$0")/../.."
python3 -B tools/ci_build.py verify-kernel "$kernel"
test -f .deps/openssl-3.5.10.tar.gz
sh tools/fetch-openssl.sh
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir "$d/guest"
cp tools/fortiswire/guest-init "$d/"
docker run --rm --network none --platform linux/amd64 -v "$PWD/../fortiswire/vpn:/vpn:ro" -v "$PWD/.deps/openssl-3.5.10.tar.gz:/ssl.tgz:ro" -v "$d/guest:/out" fortis-node-native-build:local-x86_64 sh -ec '
cd /tmp
tar xzf /ssl.tgz
cd openssl-3.5.10
./Configure no-shared no-module no-dso no-tests no-apps no-docs
make -sj4 build_libs
make -s -C /vpn OUT=/out CPPFLAGS="-Iinclude -Itests -Ibench -I$PWD/include" LDLIBS="-static -L$PWD -lssl -lcrypto" CXXFLAGS="-std=c++20 -O2 -pthread" fortiswire fortis-link fortiswired /out/point_guest /out/supervisor /out/group /out/segmented
strip /out/*'
docker run --rm --network none -v "$d:/out" -v "$root:/vm.tar:ro" -v "$PWD/image/files/nftables.nft:/policy:ro" -v "$PWD/image/link-busybox-applets.sh:/link:ro" -v "$PWD/../fortiswire/vpn/tests/credentials.sh:/keys.sh:ro" fortis-disk-tools:qa-arm64 sh -ec '
mkdir /tmp/r
cd /tmp/r
tar xf /vm.tar
sh /link /tmp/r
mkdir -p test/keys test/client test/server dev proc sys tmp etc/fortis/firewall.d
cp /out/guest/* test/
cp /out/guest-init init
chmod 755 init
cp /policy etc/nftables.nft
(cd test/keys; sh /keys.sh)
for role in server client; do cp test/keys/client.pem test/keys/server.pem test/keys/ca.pem test/keys/$role.key test/$role; done
truncate -s 300M /out/test.raw
mkfs.ext4 -q -F -d /tmp/r /out/test.raw'

for bus in blk scsi nvme; do
case "$bus" in
blk) set -- -drive file=/test.raw,format=raw,if=virtio,snapshot=on -append 'root=/dev/vda rw console=ttyS0 init=/init panic=1' ;;
scsi) set -- -drive file=/test.raw,format=raw,if=none,id=drive0,snapshot=on -device virtio-scsi-pci -device scsi-hd,drive=drive0 -append 'root=/dev/sda rw console=ttyS0 init=/init panic=1' ;;
nvme) set -- -drive file=/test.raw,format=raw,if=none,id=drive0,snapshot=on -device nvme,drive=drive0,serial=nvme1 -append 'root=/dev/nvme0n1 rw console=ttyS0 init=/init panic=1' ;;
esac
docker run --rm --network none -v "$kernel/bzImage:/kernel:ro" -v "$d/test.raw:/test.raw:ro" fortis-compat-qemu-boot:latest timeout 120 qemu-system-x86_64 -machine q35 -cpu max -smp 2 -m 1024 -nic none -nographic -no-reboot -kernel /kernel "$@" >"$d/$bus.log" 2>&1 || { tail -80 "$d/$bus.log"; exit 1; }
  if ! grep -q '^GUEST-PASSED' "$d/$bus.log" || grep -q GUEST-FAILED "$d/$bus.log"; then
    tail -80 "$d/$bus.log"
    exit 1
  fi
  echo "FortisWire passed on $bus"
done
