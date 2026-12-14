# Sourced inside gateway-test.sh with two private Docker bridges.
v6() {
  docker network inspect --format "{{(index .Containers \"$2\").IPv6Address}}" "$1" | cut -d/ -f1
}
route6() {
  namespace=$1
  shift
  docker run --rm --network "container:$namespace" --cap-drop ALL --cap-add NET_ADMIN \
    --security-opt no-new-privileges --entrypoint /bin/busybox "$os_image" ip -6 route add "$@"
}
via=$(v6 "$back" "$b")
backend=$(v6 "$back" "$c")
test -n "$via" && test -n "$backend" || exit 1
# No public uplink. A single simulated public address on the backend
# and the negotiated client prefix use explicit return routes.
route6 "$b" 2606:4700:4700::1111/128 via "$backend"
route6 "$c" fd46:5700:1::/64 via "$via"
cat >>"$tmp/gateway.nft" <<RULES
add counter inet fortis ipv6_out
add counter inet fortis ipv6_in
insert rule inet fortis input iifname "fwpoint0" drop
add rule inet fortis input ip saddr $client ip daddr $server udp dport 41202 accept
add rule inet fortis forward iifname "fwpoint0" ip6 saddr fd46:5700:1::1 ip6 daddr 2606:4700:4700::1111 udp dport 15353 counter name ipv6_out accept
add rule inet fortis forward iifname "fwpoint0" ip6 saddr fd46:5700:1::1 ip6 daddr 2606:4700:4700::1111 tcp dport 18443 counter name ipv6_out accept
add rule inet fortis forward oifname "fwpoint0" ip6 daddr fd46:5700:1::1 ip6 saddr 2606:4700:4700::1111 ct state established counter name ipv6_in accept
RULES
nft -f - <"$tmp/gateway.nft"
docker exec "$b" cp client.pem client-1.pem
docker exec -d "$b" sh -ec 'exec ./fortiswired --exit "$1" 41202 "$2" 2>daemon.log' sh "$server" "$client"
docker exec -d "$c" sh -ec 'exec python3 -B /point/dual_check.py backend 2>backend.log'
docker exec "$a" python3 -B /point/dual_check.py "$client" "$server" || {
  docker exec "$b" cat daemon.log
  docker exec "$c" cat backend.log
  exit 1
}
for counter in ipv6_out ipv6_in; do
  nft list counter inet fortis "$counter" | grep -E 'packets [1-9][0-9]* '
done
echo 'Routed IPv6 passed through the isolated Node OS firewall in both directions'
