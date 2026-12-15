#!/bin/sh
# Run the Node OS userspace itself with the Docker host kernel.
# No published ports or changes to the host's routing/firewall/resolver.
set -eu
test "$#" = 2 || { echo 'usage: internet-test.sh STATIC_PACKAGE NODE_OS_IMAGE' >&2; exit 2; }
pkg=$(cd "$1" && pwd)
os=$2
cd "$(dirname "$0")/../.."
vpn=$(cd ../fortiswire/vpn && pwd)
image=${BUILDER:-fortis-kernel-toolchain-qualification:20261202}
docker image inspect "$os" >/dev/null
docker run --rm --network none --cap-drop ALL --entrypoint /bin/busybox "$os" sh -ec 'grep -qx ID=fortis-node-os /etc/os-release && ! command -v wg'
docker run --rm --network none --cap-drop ALL -v "$pkg:/pkg:ro" -w /pkg "$image" sha256sum -c SHA256SUMS
tmp=$(mktemp -d)
client='' server='' front='' relay='' back='' c=''
cleanup() {
  if test -n "$relay"; then
    kill "$relay" 2>/dev/null || true
    wait "$relay" 2>/dev/null || true
  fi
  if test -n "$client"; then docker rm -f "$client" >/dev/null || true; fi
  if test -n "$server"; then docker rm -f "$server" >/dev/null || true; fi
  if test -n "$c"; then docker rm -f "$c" >/dev/null || true; fi
  if test -n "$back"; then docker network rm "$back" >/dev/null || true; fi
  if test -n "$front"; then docker network rm "$front" >/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
(cd "$tmp"; sh "$vpn/tests/credentials.sh")
front=$(docker network create --internal "fw-exit-$(basename "$tmp" | tr . -)")
printf 'nameserver 1.1.1.1\noptions timeout:2 attempts:2\n' >"$tmp/resolv.conf"
dual=${FW_DUAL_STACK:-no}
public=${FW_PUBLIC_TRANSPORT:-no}
case "$dual:$public" in yes:yes|yes:no|no:yes|no:no) ;; *) exit 2 ;; esac
roam=${FW_ROAM_TEST:-0}
case "$roam" in
  0) ;;
  dynamic) test "${FW_MANAGED_TEST:-0}" = 1 && test "$dual" = no || exit 2 ;;
  *) exit 2 ;;
esac
mobile6=no
if test "${FW_FLUTTER_TEST:-0}" = emulator && test "$dual" = yes; then
  test "$public" = yes || exit 2
  mobile6=yes
fi
disable6=1
if test "$dual" = yes; then disable6=0; fi
start() {
  docker run -d --network "$front" --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges \
    --device /dev/net/tun:/dev/net/tun:rw --sysctl net.ipv6.conf.all.disable_ipv6="$disable6" \
    --sysctl net.ipv6.conf.default.disable_ipv6="$disable6" -e FW_DUAL_STACK="$dual" \
    --tmpfs /run/fw:rw,exec,nosuid,mode=0700 -w /run/fw -e FORTIS_DISPOSABLE_LAB=yes "$@"
}
# Only the desktop test creates a user-owned socket and drops the test caller's UID.
set --
if test "${FW_DESKTOP_TEST:-no}" = yes; then
  set -- --cap-add CHOWN --cap-add SETUID --cap-add SETGID
fi
client=$(start "$@" -v "$tmp/resolv.conf:/etc/resolv.conf:ro" -v "$vpn/point:/point:ro" "$image" sleep 1800)
shared=${FW_SHARED_GATEWAY:-no}
if test "${FW_FLUTTER_TEST:-0}" = emulator; then shared=yes; fi
set --
if test "${FW_MANAGED_TEST:-0}" = 1; then
  test "$dual" = no || exit 2
  if test "${FW_FLUTTER_TEST:-0}" = emulator; then
    test "$roam" = dynamic && test "$public" = yes || exit 2
  fi
  set -- --cap-add SETUID --cap-add SETGID
fi
server=$(start "$@" --sysctl net.ipv6.conf.all.forwarding="$((1-disable6))" -e FW_SHARED_GATEWAY="$shared" -e FORTIS_DOCKER_RX_OFFLOAD=yes --sysctl net.ipv4.ip_forward=1 --entrypoint /bin/busybox "$os" sleep 1800)
docker network connect bridge "$server"
addr() {
  docker network inspect --format "{{(index .Containers \"$2\").IPv4Address}}" "$1" | cut -d/ -f1
}
local=$(addr "$front" "$client")
peer=$(addr "$front" "$server")
uplink=$(docker exec "$server" ip route show default | awk 'NR==1 {print $5}')
for ip in "$local" "$peer"; do case "$ip" in ''|*[!0-9.]*) exit 1;; esac; done
case "$uplink" in eth[0-9]) ;; *) echo "Expected a private gateway with one default route" >&2; exit 1;; esac
install_file() {
  docker exec -i "$1" sh -ec 'umask 077; cat > "$1"' sh "$3" <"$2"
}
for id in "$client" "$server"; do
  install_file "$id" "$tmp/ca.pem" ca.pem
  install_file "$id" "$tmp/server.pem" server.pem
done
install_file "$server" "$tmp/server.key" server.key
if test "${FW_FLUTTER_TEST:-0}" = emulator; then
  test "${FW_EMULATOR:-}" = emulator-5584
  device() { adb -s "$FW_EMULATOR" "$@"; }
  package=io.fortisnet.vpn
  tools=$PWD/tools/fortiswire
  . "$tools/android-enroll.sh"
  enroll_android
  install_file "$server" "$tmp/client.pem" client-1.pem
elif test "${FW_MANAGED_TEST:-0}" = 1; then
  install_file "$client" "$tmp/client.key" client.key
else
  install_file "$server" "$tmp/client.pem" client-1.pem
  install_file "$client" "$tmp/client.pem" client.pem
  install_file "$client" "$tmp/client.key" client.key
fi
gateway=$pkg
web_ports='{ 80, 443 }'
if test "${FW_FLUTTER_TEST:-0}" = emulator; then
  web_ports=443
  if test -n "${FW_LAB_GATEWAY:-}"; then
    gateway=$(cd "$FW_LAB_GATEWAY" && pwd)
    (cd "$gateway"; grep -Eq '^[0-9a-f]{64}  fortiswired$' SHA256SUMS && shasum -a 256 -c SHA256SUMS)
  fi
fi
install_file "$server" "$gateway/fortiswired" fortiswired
install_file "$client" "$pkg/fortis-link" fortis-link
docker exec "$client" chmod 700 fortis-link
docker exec "$server" chmod 700 fortiswired
sed '/^include /d' image/files/nftables.nft >"$tmp/exit.nft"
if test "${FW_MANAGED_TEST:-0}" = 1; then
  printf 'exit %s %s\n' "$peer" "$local" >"$tmp/gateway.conf"
  set --
  if test "$public" = yes; then set -- --public-transport; fi
  python3 -B tools/fortiswire/gateway_policy.py "$tmp/gateway.conf" "$uplink" "$@" >>"$tmp/exit.nft"
  if test "$roam" = dynamic; then
    # Use only private lab sources. Never expose a roaming listener on
    # Docker's internet-facing bridge. Exercise the public rules separately.
    printf 'exit %s roam\n' "$peer" >"$tmp/gateway.conf"
    if test "${FW_FLUTTER_TEST:-0}" = emulator; then
      subnet=$(docker network inspect --format '{{(index .IPAM.Config 0).Subnet}}' "$front")
      alternate=$(python3 -c 'import ipaddress,sys; print(ipaddress.IPv4Network(sys.argv[1])[-2])' "$subnet")
      test "$alternate" != "$local" && test "$alternate" != "$peer" || exit 1
      docker run --rm --network "container:$client" --cap-drop ALL --cap-add NET_ADMIN \
        --entrypoint /bin/busybox "$os" ip addr add "$alternate/32" dev eth0
      cat >>"$tmp/exit.nft" <<RULES
add counter inet fortis alternate_path
add rule inet fortis input ip saddr $alternate ip daddr $peer udp dport 41202 counter name alternate_path accept
RULES
    fi
  fi
else
cat >>"$tmp/exit.nft" <<RULES
add counter inet fortis outbound_tcp
add counter inet fortis outbound_dns
insert rule inet fortis input iifname "fwpoint0" drop
add rule inet fortis input ip saddr $local ip daddr $peer udp dport 41202 accept
add rule inet fortis forward iifname "fwpoint0" ip daddr { 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/3 } drop
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 ip daddr 1.1.1.1 udp dport 53 counter name outbound_dns accept
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 tcp dport $web_ports counter name outbound_tcp accept
add rule inet fortis forward iifname "$uplink" oifname "fwpoint0" ip daddr 192.0.2.1 ct state established accept
table ip fw_exit {
  chain post {
    type nat hook postrouting priority srcnat; policy accept;
    iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 masquerade
  }
}
RULES
if test "$public" = yes; then
  # Reserved destinations have already been dropped. Keep port 53 bound
  # to the configured resolver for both transports.
  cat >>"$tmp/exit.nft" <<RULES
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 ip daddr 1.1.1.1 tcp dport 53 counter name outbound_dns accept
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 tcp dport != 53 counter name outbound_tcp accept
add rule inet fortis forward iifname "fwpoint0" oifname "$uplink" ip saddr 192.0.2.1 udp dport != 53 counter accept
RULES
fi
fi
if test "$mobile6" = yes; then
  back=$(docker network create --internal --ipv6 "fw-back-$(basename "$tmp" | tr . -)")
  c=$(docker run -d --network "$back" --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges \
    -v "$vpn/point:/point:ro" -e FORTIS_DISPOSABLE_LAB=yes "$image" sleep 1800)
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
fi
# The Linux probe has no default route except the tunnel. Count packets
# reaching the default deny policy. An independent later chain prevents an
# unintended accept from sending the test traffic to the alternate resolver.
check_dns=no
if test "${FW_FLUTTER_TEST:-0}" != emulator && test "${FW_DESKTOP_TEST:-no}" != yes; then
  check_dns=yes
  cat >>"$tmp/exit.nft" <<'RULES'
add counter inet fortis denied_dns_udp
add counter inet fortis denied_dns_tcp
add counter inet fortis escaped_dns
add rule inet fortis forward iifname "fwpoint0" ip daddr 1.0.0.1 udp dport 53 counter name denied_dns_udp
add rule inet fortis forward iifname "fwpoint0" ip daddr 1.0.0.1 tcp dport 53 counter name denied_dns_tcp
add chain inet fortis dns_guard { type filter hook forward priority 10; policy accept; }
add rule inet fortis dns_guard iifname "fwpoint0" ip daddr 1.0.0.1 counter name escaped_dns drop
RULES
fi
docker exec -i "$server" nft -f - <"$tmp/exit.nft"
if test "${FW_MANAGED_TEST:-0}" = 1; then
  docker exec "$server" sh -ec '
    d=/var/lib/fortis/fortiswire
    mkdir -p "$d"
    chmod 711 "$d"
    cp server.key server.pem ca.pem "$d"
    chmod 600 "$d/server.key"
  '
  install_file "$server" "$tmp/gateway.conf" /var/lib/fortis/fortiswire/gateway.conf
  probe=$PWD/tools/fortiswire/managed_probe.py
  if test "${FW_FLUTTER_TEST:-0}" = emulator; then
    digest=$(openssl x509 -in "$tmp/client.pem" -outform DER | shasum -a 256 | cut -d' ' -f1)
    { printf 'grant 1 %s\n' "$digest"; cat "$tmp/client.pem"; } |
      docker exec -i "$server" ./fortiswired --manage
    printf "%s" "$alternate" | docker exec -i "$client" sh -ec 'cat >/run/fw/alternate-source'
  else
    (cd "$tmp"; python3 -B "$probe" "$server" "$peer" grant)
    install_file "$client" "$tmp/managed.pem" client.pem
  fi
  docker exec -d "$server" sh -ec 'exec ./fortiswired --gateway 2>server.log'
else
  docker exec -d "$server" sh -ec 'exec ./fortiswired --exit "$1" 41202 "$2" 2>server.log' sh "$peer" "$local"
fi
if test "${FW_FLUTTER_TEST:-0}" = emulator; then
  install_file "$client" tools/fortiswire/android_relay.py relay.py
  FW_SWITCH_FILE="$tmp/switch" python3 -B tools/fortiswire/android_relay.py "$client" "$peer" &
  relay=$!
  if test "$mobile6" = yes; then device shell run-as "$package" touch no_backup/wire/dual; fi
  echo device >"$tmp/scope"
  echo 10.0.2.2 >"$tmp/endpoint"
  if test "$public" = yes; then device shell run-as "$package" touch no_backup/wire/public; fi
  if test "$shared" = yes; then
    device shell run-as "$package" touch no_backup/wire/handover
  fi
  kill -0 "$relay"
  activate_android
  if test "$roam" = dynamic; then
    echo 'Connect in FortisLab. Testing roaming and revocation automatically.'
    for _ in $(seq 1 180); do
      if docker exec "$server" grep -q '^Private point active$' server.log; then break; fi
      sleep 1
    done
    docker exec "$server" grep -q '^Private point active$' server.log
    sleep 5
    check_peer() {
      docker exec "$server" cat /proc/net/udp | python3 -c '
import socket, sys
expected = socket.inet_aton(sys.argv[1])[::-1].hex().upper()
if not any(row.split()[1].endswith(":A0F2") and row.split()[2].startswith(expected + ":")
           for row in list(sys.stdin)[1:]):
    sys.exit("Gateway did not connect to the expected outer address")' "$1"
    }
    check_peer "$local"
    FW_SWITCH_FILE="$tmp/switch" FW_RADIO_OUTAGE=yes sh tools/fortiswire/check-mobile-recovery.sh "$server"
    check_peer "$alternate"
    docker exec "$server" nft list counter inet fortis alternate_path | grep -E 'packets [1-9][0-9]* '
    printf 'revoke 1 %s\n' "$digest" | docker exec -i "$server" ./fortiswired --manage
    sleep 3
    docker exec "$server" test ! -d /sys/class/net/fwpoint0
    echo 'Managed gateway revoked the roamed Android session.'
  else
    echo 'Connect in FortisLab. Type status, sample, revoke or restore. Press Enter to finish.'
    if test "$mobile6" = yes; then echo 'Type stream6 to check TCP continuity over 235 seconds.'; fi
    if test "$public" = yes; then echo 'Type recovery for gateway suspension or outage for 50 seconds in airplane mode.'; fi
    while read -r action; do
      case "$action" in
        "") break ;;
        revoke) docker exec "$server" touch revoked-1 ;;
        restore) docker exec "$server" rm -f revoked-1 ;;
        recovery|outage)
          if test "$public" = yes; then
            radio=no
            if test "$action" = outage; then radio=yes; fi
            FW_RADIO_OUTAGE=$radio sh tools/fortiswire/check-mobile-recovery.sh "$server"
          else
            echo 'Use the public IPv4 emulator profile for this check.'
          fi ;;
        stream6)
          if test "$mobile6" = yes; then
            sh tools/fortiswire/check-mobile-v6.sh "$server" "$c"
          else
            echo 'Use the dual-stack emulator profile for this check.'
          fi ;;
        status)
          docker exec "$server" cat server.log
          docker exec "$server" nft list counter inet fortis outbound_tcp
          docker exec "$server" nft list counter inet fortis outbound_dns
          if test "$mobile6" = yes; then
            docker exec "$server" nft list counter inet fortis ipv6_out
            docker exec "$server" nft list counter inet fortis ipv6_in
            docker exec "$c" cat /tmp/echo.log
          fi
          device shell ip addr show tun0 | head -1
          docker exec -i "$server" sh -s fwpoint0 "$uplink" <tools/fortiswire/link-snapshot.sh || echo 'No active gateway tunnel' ;;
        sample) docker exec -i "$server" sh -s 10 <tools/fortiswire/gateway-sample.sh || echo 'No stable 10-second interval' ;;
        *) echo 'Choose status, sample, revoke, restore or Enter' ;;
      esac
    done
  fi
  device shell am force-stop "$package"
  device shell run-as "$package" rm -rf no_backup/wire
  docker exec "$server" cat server.log
  docker exec "$server" grep -q '^Private point active$' server.log
  for counter in outbound_dns outbound_tcp; do
    docker exec "$server" nft list counter inet fortis "$counter" | grep -E 'packets [1-9][0-9]* '
  done
  exit
fi
if test "${FW_DESKTOP_TEST:-no}" = yes; then
  docker exec "$client" mkdir -m 0711 /run/fortiswire
  docker exec -d "$client" sh -ec 'exec python3 -B /point/agent.py client --internet --binary ./fortis-link --credentials . --local "$1" 41207 --peer "$2" 41202 --tun --control /run/fortiswire/control --desktop-uid 10001 2>desktop.log' sh "$local" "$peer"
  docker exec "$client" python3 -B /point/desktop_check.py || {
    docker exec "$client" cat desktop.log
    exit 1
  }
  exit
fi
docker exec -d "$client" sh -ec 'exec python3 -B /point/agent.py client --internet --binary ./fortis-link --credentials . --local "$1" 41207 --peer "$2" 41202 --tun --control /run/fw/control 2>agent.log' sh "$local" "$peer"
docker exec -e FW_DNS_CHECK="$check_dns" "$client" python3 -B /point/exit_check.py || {
  docker exec "$server" cat server.log
  docker exec "$server" ip route
  docker exec "$server" nft list counter inet fortis outbound_dns
  docker exec "$server" nft list counter inet fortis outbound_tcp
  docker exec "$client" cat agent.log
  docker exec "$client" cat /proc/net/route
  exit 1
}
for counter in outbound_dns outbound_tcp; do
  docker exec "$server" nft list counter inet fortis "$counter" | grep -E 'packets [1-9][0-9]* '
done
for counter in denied_dns_udp denied_dns_tcp; do
  docker exec "$server" nft list counter inet fortis "$counter" | grep -E 'packets [1-9][0-9]* '
done
docker exec "$server" nft list counter inet fortis escaped_dns | grep -E 'packets 0 '
echo "Alternate UDP and TCP DNS reached default deny. No packets escaped."
echo "Node OS forwarded public DNS and verified HTTPS. No fallback route remains."
case "${FW_FLUTTER_TEST:-0}" in
  1) FORTISWIRE_INTERNET=yes python3 -B "$vpn/point/relay.py" "$client" "$PWD/../vpn" ;;
  run) FORTISWIRE_INTERNET=yes python3 -B "$vpn/point/relay.py" "$client" "$PWD/../vpn" run ;;
esac
if test "${FW_FLUTTER_TEST:-0}" != run; then
  docker exec -d "$client" sh -ec 'exec python3 -B /point/exit_check.py loss 2>loss.log'
  wait_marker() {
    for _ in $(seq 1 60); do
      if docker exec "$client" test -e "$1"; then return; fi
      sleep .4
    done
    docker exec "$client" cat agent.log loss.log
    exit 1
  }
  wait_marker exit-live
  if test "${FW_MANAGED_TEST:-0}" = 1; then
    (cd "$tmp"; python3 -B "$probe" "$server" "$peer" revoke)
  else
    docker kill "$server" >/dev/null
  fi
  wait_marker exit-closed
  echo 'Peer loss removed the TUN and left no internet route.'
fi
