# Sourced by the Linux and Android isolated IPv6 tests.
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
# No public IPv6 uplink. A single simulated public address on the backend
# and the negotiated client prefix use explicit return routes.
route6 "$b" 2606:4700:4700::1111/128 via "$backend"
route6 "$c" fd46:5700:1::/64 via "$via"
cat >>"$rules_file" <<RULES
add counter inet fortis ipv6_out
add counter inet fortis ipv6_in
add rule inet fortis forward iifname "fwpoint0" ip6 saddr fd46:5700:1::1 ip6 daddr 2606:4700:4700::1111 udp dport 15353 counter name ipv6_out accept
add rule inet fortis forward iifname "fwpoint0" ip6 saddr fd46:5700:1::1 ip6 daddr 2606:4700:4700::1111 tcp dport 18443 counter name ipv6_out accept
add rule inet fortis forward oifname "fwpoint0" ip6 daddr fd46:5700:1::1 ip6 saddr 2606:4700:4700::1111 ct state established counter name ipv6_in accept
RULES
