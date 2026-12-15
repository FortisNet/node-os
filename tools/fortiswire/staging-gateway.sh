#!/bin/sh
# Called by staging-test.sh inside a disposable root-owned directory in /run.
set -eu
umask 077
tag=${PWD##*/}
case "$PWD" in /run/fwtest????????) ;; *) exit 2;; esac
local_ip=$1
client_ip=$2
uplink=/proc/sys/net/ipv4/conf/eth0/forwarding
tun=/proc/sys/net/ipv4/conf/fwpoint0/forwarding
test "$(cat "$uplink")" = 0
test ! -e "$tun"
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0
test -c /dev/net/tun
ip route show default | grep -q 'dev eth0 '
nft list chain inet fortis forward | grep -q 'policy drop'
! grep -qi ':A0F2 ' /proc/net/udp || exit 1
pid=''
applied=''
jail=''
managed=${3:-0}
cleanup() {
  trap - EXIT
  set +e
  if test -n "$pid"; then kill "$pid"; wait "$pid"; fi
  if test -n "$jail"; then rm -rf "$jail"; fi
  rm -f server.key
  if test -n "$applied"; then
    echo 0 >"$uplink"
    for chain in input forward; do
      nft -a list chain inet fortis "$chain" | awk -v tag="$tag" -v chain="$chain" '
        index($0, "comment \"" tag "\"") && $(NF-1)=="handle" {
          print "delete rule inet fortis", chain, "handle", $NF
        }'
    done >remove.nft
    echo "delete table ip $tag" >>remove.nft
    nft -f remove.nft || exit 1
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
if test "$managed" = 1; then
  # /run is nodev. Give this instance a private root and only the TUN
  # character device. Never touch the node's persistent device registry.
  mkdir -m 700 "/.$tag"
  jail=/.$tag
  d=$jail/var/lib/fortis/fortiswire
  mkdir -p "$d" "$jail/dev/net"
  chmod 711 "$d"
  mknod "$jail/dev/net/tun" c 10 200
  cp fortiswired "$jail/"
  cp ca.pem server.pem server.key "$d/"
  printf "exit %s %s\n" "$local_ip" "$client_ip" >"$d/gateway.conf"
fi
cat >add.nft <<RULES
insert rule inet fortis input iifname "fwpoint0" drop comment "$tag"
add rule inet fortis input iifname "eth0" ip saddr $client_ip ip daddr $local_ip udp dport 41202 counter accept comment "$tag"
add rule inet fortis forward iifname "fwpoint0" ip daddr { 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/3 } drop comment "$tag"
add rule inet fortis forward iifname "fwpoint0" oifname "eth0" ip saddr 192.0.2.1 ip daddr 1.1.1.1 udp dport 53 counter accept comment "$tag"
add rule inet fortis forward iifname "fwpoint0" oifname "eth0" ip saddr 192.0.2.1 tcp dport 443 counter accept comment "$tag"
add rule inet fortis forward iifname "eth0" oifname "fwpoint0" ip daddr 192.0.2.1 ct state established counter accept comment "$tag"
create table ip $tag
add chain ip $tag post { type nat hook postrouting priority srcnat; policy accept; }
add rule ip $tag post iifname "fwpoint0" oifname "eth0" ip saddr 192.0.2.1 counter masquerade
RULES
nft -c -f add.nft
nft -f add.nft
applied=yes
echo 1 >"$uplink"
start_worker() {
  if test "$managed" = 1; then
    chroot "$jail" /fortiswired --gateway &
  else
    FORTIS_DISPOSABLE_LAB=yes ./fortiswired --exit "$local_ip" 41202 "$client_ip" &
  fi
  pid=$!
}
start_worker
# A bounded lifetime also closes the listener if the operator loses SSH.
for i in $(seq 1 900); do
  if test -e stop; then break; fi
  if test -e pause; then
    if test -n "$pid"; then
      kill "$pid"
      wait "$pid" || true
      pid=
      touch paused
    fi
    sleep 0.2
    continue
  fi
  if test -z "$pid"; then
    start_worker
    rm paused
  fi
  kill -0 "$pid"
  if test -f "$tun" && test "$(cat "$tun")" = 0; then
    echo 1 >"$tun" || true
  fi
  if test "$i" = 4; then touch ready; fi
  sleep 0.2
done
nft list chain inet fortis forward | grep "$tag"
nft list table ip "$tag"
