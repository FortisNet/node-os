#!/bin/sh
# Private Docker networks only. The nft process joins our newly-created gateway.
set -eu
test "$#" = 2 || { echo "usage: gateway-test.sh PACKAGE NODE_OS_IMAGE" >&2; exit 2; }
package=$(cd "$1" && pwd)
os_image=$2
cd "$(dirname "$0")/../.."
vpn=$(cd ../fortiswire/vpn && pwd)
image=${BUILDER:-fortis-kernel-toolchain-qualification:20261202}
docker image inspect "$os_image" >/dev/null
docker run --rm --network none --cap-drop ALL -v "$package:/pkg:ro" -w /pkg "$image" sha256sum -c SHA256SUMS
tmp=$(mktemp -d)
a= b= c= front= back=
cleanup() {
  for id in "$a" "$b" "$c"; do
    if test -n "$id"; then docker rm -f "$id" >/dev/null || true; fi
  done
  for net in "$front" "$back"; do
    if test -n "$net"; then docker network rm "$net" >/dev/null || true; fi
  done
  rm -rf "$tmp"
}
trap cleanup EXIT
(cd "$tmp"; sh "$vpn/tests/credentials.sh")
prefix=fw-gateway-$(basename "$tmp" | tr . -)
front=$(docker network create --internal "$prefix-front")
if test "${FW_ROUTED_V6:-0}" = 1; then
  back=$(docker network create --internal --ipv6 "$prefix-back")
else
  back=$(docker network create --internal "$prefix-back")
fi
start() {
  net=$1
  shift
  docker run -d --network "$net" --cap-drop ALL --security-opt no-new-privileges "$@" \
    --tmpfs /run/fw:rw,exec,nosuid,mode=0700 -w /run/fw -e FORTIS_DISPOSABLE_LAB=yes \
    -v "$PWD/tools/fortiswire/gateway_check.py:/check.py:ro" -v "$vpn/point:/point:ro" \
    -e PYTHONPATH=/point "$image" sleep 120
}
if test "${FW_ROUTED_V6:-0}" = 1; then
  a=$(start "$front" --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun:rw -e FW_DUAL_STACK=yes --sysctl net.ipv6.conf.default.disable_ipv6=0)
  b=$(start "$front" --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun:rw -e FW_DUAL_STACK=yes -e FW_SHARED_GATEWAY=yes --sysctl net.ipv6.conf.default.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1)
  c=$(start "$back" --cap-add NET_ADMIN)
else
  a=$(start "$front" --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun:rw)
  b=$(start "$front" --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun:rw --sysctl net.ipv4.ip_forward=1)
  c=$(start "$back")
fi
docker network connect "$back" "$b"
addr() {
  docker network inspect --format "{{(index .Containers \"$2\").IPv4Address}}" "$1" | cut -d/ -f1
}
client=$(addr "$front" "$a")
server=$(addr "$front" "$b")
exit_ip=$(addr "$back" "$b")
target=$(addr "$back" "$c")
for ip in "$client" "$server" "$exit_ip" "$target"; do
  case "$ip" in ''|*[!0-9.]*) exit 1;; esac
done
install_role() {
  for file in ca.pem server.pem client.pem "$2.key"; do
    docker exec -i "$1" sh -ec 'umask 077; cat > "$1"' sh "$file" <"$tmp/$file"
  done
  docker exec -i "$1" sh -ec 'cat > "$1"; chmod 700 "$1"' sh "$3" <"$package/$3"
}
install_role "$a" client fortis-link
install_role "$b" server fortiswired
nft() {
  docker run --rm -i --network "container:$b" --cap-drop ALL --cap-add NET_ADMIN \
    --security-opt no-new-privileges --entrypoint /usr/sbin/nft "$os_image" "$@"
}
# Only this namespace receives the test rules. The ordinary Node OS policy
# is unchanged on disk. Keep the backend isolated from the transport network.
sed '/^include /d' image/files/nftables.nft > "$tmp/gateway.nft"
if test "${FW_ROUTED_V6:-0}" = 1; then
  . tools/fortiswire/routed-v6.sh
  exit 0
fi
cat >>"$tmp/gateway.nft" <<RULES
add counter inet fortis denied_local
add counter inet fortis denied_exit
insert rule inet fortis input iifname "fwpoint0" counter name denied_local drop
insert rule inet fortis input iifname "fwpoint0" ip saddr 192.0.2.1 ip daddr 192.0.2.2 udp dport 53 accept
add rule inet fortis input ip saddr $client ip daddr $server udp dport 41202 accept
add rule inet fortis forward iifname "fwpoint0" ip saddr 192.0.2.1 ip daddr $target meta l4proto { tcp, udp } th dport 18443 ct status dnat accept
add rule inet fortis forward iifname "fwpoint0" counter name denied_exit drop
add rule inet fortis forward oifname "fwpoint0" ip saddr $target ip daddr 192.0.2.1 ct state established accept
table ip point_gateway {
  chain inbound {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "fwpoint0" ip saddr 192.0.2.1 ip daddr 192.0.2.2 meta l4proto { tcp, udp } th dport 18443-18444 dnat to $target
  }
  chain outbound {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 192.0.2.1 ip daddr $target ct status dnat snat to $exit_ip
  }
}
RULES
nft -f - <"$tmp/gateway.nft"
docker exec -d "$b" ./fortiswired "$server" 41202 "$client"
docker exec -d "$b" python3 -B /point/linux_check.py dns
docker exec -d "$a" python3 -B /point/agent.py client --binary ./fortis-link --credentials . \
  --local "$client" 41207 --peer "$server" 41202 --tun --control /run/fw/control
docker exec -d "$c" python3 -B /check.py backend "$target" "$exit_ip"
for i in $(seq 1 30); do
  if docker exec "$c" test -f ready; then break; fi
  sleep .1
done
docker exec "$c" test -f ready
docker exec "$a" python3 -B /check.py client
docker exec "$c" test -f verified
for counter in denied_local denied_exit; do
  nft list counter inet fortis "$counter" | grep -E 'packets [1-9][0-9]* '
done
if test "${FW_FLUTTER_TEST:-0}" = 1; then
  python3 -B "$vpn/point/relay.py" "$a" "$PWD/../vpn"
fi
for i in $(seq 1 30); do
  if docker exec "$b" test ! -e /sys/class/net/fwpoint0; then break; fi
  sleep .1
done
docker exec "$b" test ! -e /sys/class/net/fwpoint0
echo "Private gateway verified TCP and UDP translation, restricted forwarding, protected input and cleanup"
