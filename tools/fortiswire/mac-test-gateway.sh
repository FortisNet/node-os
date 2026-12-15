#!/bin/sh
# Dedicated, pre-provisioned test host. Restricted FortisWire IPv4 internet exit.
set -eu
cd /opt/fw-london
umask 077
local=$1
tester=$2
test "$(id -u)" = 0
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0
uplink=/proc/sys/net/ipv4/conf/eth0/forwarding
test "$(cat "$uplink")" = 0
test -z "$(ls /sys/class/net | grep '^fwpoint' || true)"
nft list chain inet fortis forward | grep -q 'policy drop'
test ! -e /run/fw-london.pid
trap 'exit 0' HUP TERM INT
cleanup() {
  trap - EXIT
  set +e
  if test -n "${pid:-}"; then kill "$pid"; wait "$pid"; fi
  echo 0 >"$uplink"
  for chain in input forward; do
    nft -a list chain inet fortis "$chain" | awk -v chain="$chain" '
      /comment "fw-london-test"/ && $(NF-1)=="handle" {print "delete rule inet fortis", chain, "handle", $NF}'
  done >undo.nft
  echo 'delete table ip fw_london_test' >>undo.nft
  nft -f undo.nft
  unlink /run/fw-london.pid
}
{
 printf 'exit %s' "$local"
 for i in 1 2 3 4 5 6 7 8; do printf ' %s' "$tester"; done
 echo
} >var/lib/fortis/fortiswire/gateway.conf
cat >start.nft <<RULES
create table ip fw_london_test
add chain ip fw_london_test post { type nat hook postrouting priority srcnat; policy accept; }
insert rule inet fortis input iifname "fwpoint*" drop comment "fw-london-test"
add rule inet fortis input iifname "eth0" ip saddr $tester ip daddr $local udp dport 41202-41209 counter accept comment "fw-london-test"
add rule inet fortis forward iifname "fwpoint*" ip daddr { 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/3 } drop comment "fw-london-test"
add rule inet fortis forward iifname "fwpoint*" oifname "eth0" ip saddr 192.0.2.0/28 counter accept comment "fw-london-test"
add rule inet fortis forward iifname "eth0" oifname "fwpoint*" ip daddr 192.0.2.0/28 ct state established,related counter accept comment "fw-london-test"
add rule ip fw_london_test post iifname "fwpoint*" oifname "eth0" ip saddr 192.0.2.0/28 counter masquerade
RULES
nft -c -f start.nft
nft -f start.nft
trap cleanup EXIT
echo $$ >/run/fw-london.pid
echo 1 >"$uplink"
chroot /opt/fw-london /fortiswired --gateway &
pid=$!
while kill -0 "$pid" 2>/dev/null; do
  for f in /proc/sys/net/ipv4/conf/fwpoint[0-7]/forwarding; do
    if test -f "$f" && test "$(cat "$f" 2>/dev/null)" = 0; then echo 1 >"$f" || true; fi
  done
  sleep 0.5
done
exit 1
