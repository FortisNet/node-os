# Sourced inside gateway-test.sh with two private Docker bridges.
rules_file=$tmp/gateway.nft
. tools/fortiswire/v6-backend.sh
cat >>"$rules_file" <<RULES
insert rule inet fortis input iifname "fwpoint0" drop
add rule inet fortis input ip saddr $client ip daddr $server udp dport 41202 accept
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
