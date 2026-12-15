#!/bin/sh
# Root-only disposable test directory on the preconfigured London test gateway.
# Keep the managed gateway, its NAT and the host forwarding settings unchanged.
set -eu
umask 077
tag=${PWD##*/}
echo "$PWD" | grep -Eq '^/run/fwudp[a-zA-Z0-9]{8}$'
source_ip=$1
case ${2:-no} in
  yes) export FW_LONDON_SOAK=yes; ticks=19500 ;;
  no) ticks=700 ;;
  *) exit 2 ;;
esac
echo "$source_ip" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
test ! -e /sys/class/net/fwpoint10
test "$(cat /proc/sys/net/ipv4/conf/eth0/forwarding)" = 1
! grep -qi ':A0FC ' /proc/net/udp || exit 2
nft list chain inet fortis forward | grep -F 'iifname "fwpoint*" oifname "eth0" ip saddr 192.0.2.0/28' >/dev/null
nft list chain ip fw_london_test post | grep -q masquerade
pid=
cleanup() {
  trap - EXIT HUP INT TERM
  if test -n "$pid"; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  nft -a list chain inet fortis input >rules
  awk -v tag="$tag" 'index($0, tag) && $(NF-1)=="handle" {print "delete rule inet fortis input handle", $NF}' rules >remove.nft
  if test -s remove.nft; then nft -f remove.nft; fi
  grep -F "$tag" rules || true
  if test -f auth.raw; then unlink auth.raw; fi
  if test -f gateway.digest; then unlink gateway.digest; fi
  if test -f source; then unlink source; fi
  if test -f server.key; then unlink server.key; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
echo "add rule inet fortis input iifname \"eth0\" ip saddr $source_ip ip daddr 138.68.172.190 udp dport 41212 counter accept comment \"$tag\"" >add.nft
nft -c -f add.nft
nft -f add.nft
if test -n "${3:-}"; then
  vm=$3
  case "$vm" in /tmp/fwvm????????) ;; *) exit 2 ;; esac
  case "${vm#/tmp/fwvm}" in *[!a-zA-Z0-9]*) exit 2 ;; esac
  test "${2:-no}" = no
  test -c /dev/kvm
  test "$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)" -gt 246000
  echo "$source_ip" >source
  sha256sum london | cut -d " " -f1 >gateway.digest
  tar cf auth.raw gateway.digest source client.id ca.pem server.pem server.key client-1.pem
  # Give the guest only a read-only test credential disk. QEMU drops root
  # and chroots before executing guest code. No TAP, host routes or mounts.
  "$vm/ld" --library-path "$vm/libs" "$vm/qemu" -L "$vm/fw" \
    -nodefaults -no-reboot -machine q35,accel=kvm -cpu host -smp 1 -m 168 \
    -display none -serial stdio -run-with "user=65534:65534,chroot=$vm/jail" \
    -netdev user,id=n,hostfwd=udp:138.68.172.190:41212-10.0.2.15:41212 \
    -device virtio-net-pci,netdev=n,romfile= \
    -drive "file=$vm/exit.raw,if=virtio,format=raw,readonly=on" \
    -drive "file=$PWD/auth.raw,if=virtio,format=raw,readonly=on" \
    -kernel "$vm/bzImage" -append "root=/dev/vda ro console=ttyS0 init=/init panic=1 nr_cpus=1 swiotlb=1024 cma=0 quiet" &
else
  test -c /dev/fortiswire-gateway
  FORTIS_DISPOSABLE_LAB=yes ./london --exit 138.68.172.190 41212 "$source_ip" &
fi
pid=$!
i=0
while test "$i" -lt "$ticks"; do
  i=$((i+1))
  if test "${FW_LONDON_SOAK:-no}" = yes && test -f pause; then
    sed 's/^add /insert /; s/counter accept/counter drop/; s/"$/pause"/' add.nft >pause.nft
    nft -f pause.nft
    touch paused
    sleep 15
    nft -a list chain inet fortis input >rules
    awk -v tag="${tag}pause" 'index($0, tag) && $(NF-1)=="handle" {print "delete rule inet fortis input handle", $NF}' rules >remove.nft
    test -s remove.nft
    nft -f remove.nft
    grep -F "${tag}pause" rules
    unlink pause
    unlink paused
  fi
  if test -e stop; then exit 0; fi
  kill -0 "$pid"
  if test ! -e ready && grep -qi ':A0FC ' /proc/net/udp; then touch ready; fi
  f=/proc/sys/net/ipv4/conf/fwpoint10/forwarding
  if test -f "$f" && test "$(cat "$f")" = 0; then echo 1 >"$f" || true; fi
  sleep 0.2
done
