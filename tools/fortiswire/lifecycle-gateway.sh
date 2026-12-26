#!/bin/sh
# Long-lived private exit gateway for the Android lifecycle and leak harness
# (../vpn/tool/lifecycle-android.sh). Same isolated Docker layout as the
# emulator branch of internet-test.sh: Node OS userspace on Docker's kernel,
# no published ports, no change to the host's routes, firewall or resolver.
# Differences: no terminal prompt, a longer lifetime, and the container
# names are written to STATE_DIR so the harness can suspend, stop and
# restart only this gateway, and a fault hop (lifecycle_impair.py) sits in
# front of it. Disposable credentials stay in STATE_DIR.
set -eu
test "$#" = 3 || { echo 'usage: lifecycle-gateway.sh STATIC_PACKAGE NODE_OS_IMAGE STATE_DIR' >&2; exit 2; }
pkg=$(cd "$1" && pwd)
os=$2
tmp=$(cd "$3" && pwd)
test -z "$(ls -A "$tmp")" || { echo 'STATE_DIR must be empty' >&2; exit 2; }
test "${FW_EMULATOR:-}" = emulator-5584
ttl=${FW_LAB_TTL:-7200}
case "$ttl" in ''|*[!0-9]*) exit 2 ;; esac
cd "$(dirname "$0")/../.."
vpn=$(cd ../fortiswire/vpn && pwd)
image=${BUILDER:-fortis-kernel-toolchain-qualification:20261202}
docker image inspect "$os" "$image" >/dev/null
docker run --rm --network none --cap-drop ALL --entrypoint /bin/busybox "$os" sh -ec 'grep -qx ID=fortis-node-os /etc/os-release && ! command -v wg'
docker run --rm --network none --cap-drop ALL -v "$pkg:/pkg:ro" -w /pkg "$image" sha256sum -c SHA256SUMS
client='' server='' front='' relay='' back='' c=''
# FW_DUAL_STACK=yes adds the lab's routed IPv6 exit (v6-backend.sh): a second
# internal Docker network and a backend that plays one public IPv6 address.
dual=${FW_DUAL_STACK:-no}
case "$dual" in yes|no) ;; *) exit 2 ;; esac
disable6=1
if test "$dual" = yes; then disable6=0; fi
cleanup() {
  trap - EXIT
  if test -n "$relay"; then
    kill "$relay" 2>/dev/null || true
    wait "$relay" 2>/dev/null || true
  fi
  if test -n "$client"; then docker rm -f "$client" >/dev/null || true; fi
  if test -n "$server"; then docker rm -f "$server" >/dev/null || true; fi
  if test -n "$c"; then docker rm -f "$c" >/dev/null || true; fi
  if test -n "$back"; then docker network rm "$back" >/dev/null || true; fi
  if test -n "$front"; then docker network rm "$front" >/dev/null || true; fi
  touch "$tmp/stopped"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
(cd "$tmp"; sh "$vpn/tests/credentials.sh") >/dev/null 2>&1
front=$(docker network create --internal "fw-life-$$")
printf 'nameserver 1.1.1.1\noptions timeout:2 attempts:2\n' >"$tmp/resolv.conf"
start() {
  docker run -d --network "$front" --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges \
    --device /dev/net/tun:/dev/net/tun:rw --sysctl net.ipv6.conf.all.disable_ipv6="$disable6" \
    --sysctl net.ipv6.conf.default.disable_ipv6="$disable6" -e FW_DUAL_STACK="$dual" \
    --tmpfs /run/fw:rw,exec,nosuid,mode=0700 -w /run/fw -e FORTIS_DISPOSABLE_LAB=yes "$@"
}
client=$(start -v "$tmp/resolv.conf:/etc/resolv.conf:ro" -v "$vpn/point:/point:ro" "$image" sleep "$ttl")
server=$(start --sysctl net.ipv6.conf.all.forwarding="$((1-disable6))" -e FW_SHARED_GATEWAY=yes -e FORTIS_DOCKER_RX_OFFLOAD=yes \
  --sysctl net.ipv4.ip_forward=1 --entrypoint /bin/busybox "$os" sleep "$ttl")
docker network connect bridge "$server"
addr() {
  docker network inspect --format "{{(index .Containers \"$2\").IPv4Address}}" "$1" | cut -d/ -f1
}
local=$(addr "$front" "$client")
peer=$(addr "$front" "$server")
uplink=$(docker exec "$server" ip route show default | awk 'NR==1 {print $5}')
for ip in "$local" "$peer"; do case "$ip" in ''|*[!0-9.]*) exit 1;; esac; done
case "$uplink" in eth[0-9]) ;; *) echo 'Expected a private gateway with one default route' >&2; exit 1;; esac
install_file() {
  docker exec -i "$1" sh -ec 'umask 077; cat > "$1"' sh "$3" <"$2"
}
for id in "$client" "$server"; do
  install_file "$id" "$tmp/ca.pem" ca.pem
  install_file "$id" "$tmp/server.pem" server.pem
done
install_file "$server" "$tmp/server.key" server.key
device() { adb -s "$FW_EMULATOR" "$@"; }
package=io.fortisnet.vpn
tools=$PWD/tools/fortiswire
. "$tools/android-enroll.sh"
enroll_android
install_file "$server" "$tmp/client.pem" client-1.pem
install_file "$server" "$pkg/fortiswired" fortiswired
docker exec "$server" chmod 700 fortiswired
# The repository firewall plus the same temporary exit rules as the emulator
# branch of internet-test.sh: DNS only to 1.1.1.1, public TCP 443, no
# private or reserved destinations, masquerade on the Docker uplink.
sed '/^include /d' image/files/nftables.nft >"$tmp/exit.nft"
cat >>"$tmp/exit.nft" <<RULES
add counter inet fortis outbound_tcp
add counter inet fortis outbound_dns
insert rule inet fortis input iifname "fwpoint0" drop
add rule inet fortis input ip saddr $local ip daddr $peer udp dport 41202 accept
add rule inet fortis forward iifname "fwpoint0" ip daddr { 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/3 } drop
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 ip daddr 1.1.1.1 udp dport 53 counter name outbound_dns accept
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 tcp dport 443 counter name outbound_tcp accept
add rule inet fortis forward iifname "$uplink" oifname "fwpoint0" ip daddr 192.0.2.1 ct state established accept
table ip fw_exit {
  chain post {
    type nat hook postrouting priority srcnat; policy accept;
    iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 masquerade
  }
}
RULES
if test "$dual" = yes; then
  # The dual lab profile is the public one: any port except 53 elsewhere.
  cat >>"$tmp/exit.nft" <<RULES
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 ip daddr 1.1.1.1 tcp dport 53 counter name outbound_dns accept
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 tcp dport != 53 counter name outbound_tcp accept
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 udp dport != 53 counter accept
RULES
  back=$(docker network create --internal --ipv6 "fw-life6-$$")
  c=$(docker run -d --network "$back" --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges \
    -v "$vpn/point:/point:ro" -e FORTIS_DISPOSABLE_LAB=yes "$image" sleep "$ttl")
  docker network connect "$back" "$server"
  # Variables consumed in v6-backend.sh
  # shellcheck disable=SC2034
  b=$server
  # shellcheck disable=SC2034
  os_image=$os
  # shellcheck disable=SC2034
  rules_file=$tmp/exit.nft
  . tools/fortiswire/v6-backend.sh
  docker exec -d "$c" sh -ec 'exec python3 -B /point/dual_check.py mobile > /tmp/echo.log 2>&1'
  printf '%s\n' "$c" >"$tmp/backend"
fi
docker exec -i "$server" nft -f - <"$tmp/exit.nft"
# The harness restarts the gateway with this exact command after an outage.
printf '%s\n' "exec ./fortiswired --exit $peer 41202 $local 2>>server.log" >"$tmp/gateway-command"
docker exec -d "$server" sh -ec "$(cat "$tmp/gateway-command")"
install_file "$client" tools/fortiswire/android_relay.py relay.py
# The relay talks to a fault hop in the same container, which forwards to
# the gateway. The harness drops, loses, delays or reorders the outer UDP
# there. It also keeps the relay alive while the gateway port is closed.
install_file "$client" tools/fortiswire/lifecycle_impair.py impair.py
docker exec -d "$client" python3 -B /run/fw/impair.py "$peer"
sleep 1
start_relay() {
  python3 -B tools/fortiswire/android_relay.py "$client" 127.0.0.2 &
  relay=$!
}
start_relay
echo device >"$tmp/scope"
echo 10.0.2.2 >"$tmp/endpoint"
if test "$dual" = yes; then
  device shell run-as "$package" touch no_backup/wire/dual
  device shell run-as "$package" touch no_backup/wire/public
fi
device shell run-as "$package" touch no_backup/wire/handover
sleep 1
kill -0 "$relay"
activate_android
printf '%s\n' "$server" >"$tmp/server"
printf '%s\n' "$client" >"$tmp/client"
touch "$tmp/ready"
echo "Lifecycle gateway ready. Touch $tmp/stop to finish."
elapsed=0
while test ! -e "$tmp/stop" && test "$elapsed" -lt "$ttl"; do
  sleep 2
  elapsed=$((elapsed+2))
  # The relay gives up after ten minutes without a packet, which a client
  # that has stopped retrying produces. Keep the lab up and say so.
  if ! kill -0 "$relay" 2>/dev/null; then
    wait "$relay" 2>/dev/null || true
    echo "Emulator relay stopped after ${elapsed}s. Restarting it." >&2
    date +%s >>"$tmp/relay-restarts"
    start_relay
  fi
done
docker exec "$server" cat server.log >"$tmp/server.log" 2>/dev/null || true
for counter in outbound_dns outbound_tcp; do
  docker exec "$server" nft list counter inet fortis "$counter" 2>/dev/null | grep packets || true
done
