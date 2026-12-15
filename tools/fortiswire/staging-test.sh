#!/bin/sh
# Temporary test on a dedicated disposable Node OS droplet only.
set -eu
test "$#" = 5 || { echo 'usage: staging-test.sh IPV4 KNOWN_HOSTS IDENTITY CLIENT_PACKAGE SERVER_PACKAGE' >&2; exit 2; }
managed=${FW_MANAGED_TEST:-0}
case "$managed" in 0) ;; 1) test "$4" != android && test "${FW_FLUTTER_TEST:-1}" != run || exit 2 ;; *) exit 2 ;; esac
peer=$1
known=$2
identity=$3
client_pkg=$4
server_pkg=$5
vpn=$(cd "$(dirname "$0")/../../../fortiswire/vpn" && pwd)
tools=$(cd "$(dirname "$0")" && pwd)
builder=${BUILDER:-fortis-kernel-toolchain-qualification:20261202}
os=${NODE_OS_IMAGE:-fortis-node-os:fortiswire-exit-aarch64}
python3 -c 'import sys,ipaddress; sys.exit(not ipaddress.IPv4Address(sys.argv[1]).is_global)' "$peer"
remote() {
  ssh -i "$identity" -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known" \
    -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 \
    -o ServerAliveCountMax=2 "alpine@$peer" "$@"
}
# shellcheck disable=SC2016 # SSH_CONNECTION belongs to the remote shell.
source_ip=$(remote 'test "$(uname -m)" = x86_64 && grep -qx ID=fortis-node-os /etc/os-release && doas -n true && echo "${SSH_CONNECTION%% *}"')
python3 -c 'import sys,ipaddress; sys.exit(not ipaddress.IPv4Address(sys.argv[1]).is_global)' "$source_ip"
(cd "$server_pkg"; shasum -a 256 -c SHA256SUMS)
android=
package=io.fortisnet.vpn
device() { adb -s "$android" "$@"; }
if test "$client_pkg" = android; then
  android=${FW_EMULATOR:?Set FW_EMULATOR to the dedicated FortisLab emulator serial}
  case "$android" in emulator-[0-9]*) ;; *) exit 2;; esac
  device emu avd name | tr -d '\r' | grep -qx FortisLab
  device shell run-as "$package" id >/dev/null
else
  (cd "$client_pkg"; shasum -a 256 -c SHA256SUMS)
fi
tmp=$(mktemp -d)
client='' dir='' session=''
cleanup() {
  trap - EXIT
  set +e
  if test -n "$android"; then
    device shell am force-stop "$package"
    device shell run-as "$package" rm -rf no_backup/wire
  fi
  if test -n "$client"; then docker rm -f "$client" >/dev/null; fi
  if test -n "$session"; then
    remote "doas -n touch $dir/stop"
    wait "$session" || echo "Gateway session interrupted" >&2
    cat "$tmp/server.log"
  fi
  rm -rf "$tmp"
  if test -n "$dir"; then
    remote "doas -n sh -ec 'test ! -e /sys/class/net/fwpoint0; test ! -e /.${dir##*/}; test \"\$(cat /proc/sys/net/ipv4/conf/eth0/forwarding)\" = 0; nft list ruleset >$dir/after; if grep -qi :A0F2 /proc/net/udp || grep -q ${dir##*/} $dir/after; then exit 1; fi; rm -rf $dir'" || { echo "Check cleanup in $dir" >&2; exit 1; }
    echo "Verified gateway cleanup"
  fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
(cd "$tmp"; sh "$vpn/tests/credentials.sh")
if test -n "$android"; then
  scope=${FW_ANDROID_SCOPE:-app}
  case "$scope" in
    device) device shell getprop ro.hardware | tr -d '\r' | grep -qx ranchu ;;
    app) ;;
    *) exit 2 ;;
  esac
  echo "$scope" >"$tmp/scope"
  echo "$peer" >"$tmp/endpoint"
  . "$tools/android-enroll.sh"
  enroll_android
  activate_android
  device shell am force-stop "$package"
else
printf 'nameserver 1.1.1.1\noptions timeout:2 attempts:2\n' >"$tmp/resolv.conf"
client=$(docker run -d --network bridge --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges \
  --device /dev/net/tun:/dev/net/tun:rw --sysctl net.ipv6.conf.all.disable_ipv6=1 \
  --tmpfs /run/fw:rw,exec,nosuid,mode=0700 -w /run/fw -e FORTIS_DISPOSABLE_LAB=yes \
  -v "$tmp/resolv.conf:/etc/resolv.conf:ro" -v "$vpn/point:/point:ro" "$builder" sleep 300)
local_ip=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$client")
docker run --rm --network "container:$client" --cap-drop ALL --cap-add NET_ADMIN --entrypoint /bin/busybox "$os" sh -ec '
  gw=$(ip route show | grep "^default via " | cut -d" " -f3)
  ip route add "$1/32" via "$gw" dev eth0
  ip route del default
  nft -f - <<RULES
table inet fw_client {
 chain output {
  type filter hook output priority filter; policy drop;
  oifname "eth0" ip daddr $1 udp dport 41202 accept
  oifname "fwpoint0" accept
 }
}
RULES
  ip route' sh "$peer"
for file in ca.pem server.pem client.pem client.key fortis-link; do
  src=$tmp
  if test "$file" = fortis-link; then src=$client_pkg; fi
  docker exec -i "$client" sh -ec 'umask 077; cat >"$1"' sh "$file" <"$src/$file"
done
docker exec "$client" chmod 700 fortis-link
fi
mkdir "$tmp/stage"
cp "$server_pkg/fortiswired" "$tools/staging-gateway.sh" "$tmp/ca.pem" "$tmp/server.pem" "$tmp/server.key" "$tmp/stage/"
if test "$managed" = 0; then cp "$tmp/client.pem" "$tmp/stage/client-1.pem"; fi
(cd "$tmp/stage"; shasum -a 256 ./* >SHA256SUMS; COPYFILE_DISABLE=1 tar cf "$tmp/upload.tar" ./*)
path=$(remote 'doas -n mktemp -d /run/fwtestXXXXXXXX')
test "${#path}" = 19
echo "$path" | grep -Eq '^/run/fwtest[a-zA-Z0-9]{8}$'
dir=$path
remote "doas -n sh -ec 'cd $dir; tar xf -; chown 0:0 . ./*; chmod 700 .; chmod 600 server.key; sha256sum -c SHA256SUMS; chmod 700 fortiswired'" <"$tmp/upload.tar"
remote "doas -n sh -ec 'cd $dir; exec sh staging-gateway.sh $peer $source_ip $managed'" </dev/null >"$tmp/server.log" 2>&1 &
session=$!
for _ in $(seq 1 12); do
  if remote "doas -n test -e $dir/ready"; then break; fi
  kill -0 "$session"
  sleep .5
done
remote "doas -n test -e $dir/ready"
manage_device() {
  (cd "$tmp"; python3 -B "$tools/managed_probe.py" staging "$peer" "$1" "$known" "$identity" "${dir##*/}")
}
if test "$managed" = 1; then
  manage_device grant
  docker exec -i "$client" sh -ec 'cat >client.pem' <"$tmp/managed.pem"
fi
if test -n "$android"; then
  device shell am start -W -n "$package/.MainActivity"
  if test "$scope" = device; then
    . "$tools/android-check.sh"
    echo "Connect in FortisLab. Type check for an independent exit test, steady for five samples, or outage for recovery. Enter stops."
    while read -r action; do
      case "$action" in
        check) probe EXIT_MATCH ;;
        steady) verify_stability ;;
        outage) verify_recovery ;;
        "") break ;;
        *) echo "Type check, steady, outage, or press Enter." ;;
      esac
    done
  else
    echo "Open FortisWire on FortisLab. Press Enter here to stop the test."
    read -r _ || true
  fi
  exit 0
fi
docker exec -d "$client" sh -ec 'exec python3 -B /point/agent.py client --internet --binary ./fortis-link --credentials . --local "$1" 41207 --peer "$2" 41202 --tun --control /run/fw/control 2>agent.log' sh "$local_ip" "$peer"
docker exec "$client" python3 -B /point/exit_check.py || { docker exec "$client" cat agent.log; exit 1; }
export FORTISWIRE_INTERNET=yes
if test "${FW_FLUTTER_TEST:-1}" = run; then
  python3 -B "$vpn/point/relay.py" "$client" "$vpn/../../vpn" run
  exit 0
fi
python3 -B "$vpn/point/relay.py" "$client" "$vpn/../../vpn"
docker exec -d "$client" sh -ec 'exec python3 -B /point/exit_check.py loss 2>loss.log'
wait_marker() {
  for _ in $(seq 1 60); do
    if docker exec "$client" test -e "$1"; then return; fi
    sleep .4
  done
  docker exec "$client" cat loss.log agent.log
  exit 1
}
wait_marker exit-live
if test "$managed" = 1; then
  manage_device revoke
  wait_marker exit-closed
  remote "doas -n sh -ec 'test ! -e /sys/class/net/fwpoint0; grep -qi :A0F2 /proc/net/udp'"
  echo "Revocation removed the route with the gateway still listening."
fi
remote "doas -n touch $dir/stop"
wait "$session"
session=
cat "$tmp/server.log"
for match in 'udp dport 53' 'tcp dport 443' 'ct state established'; do
  grep -Eq "$match counter packets [1-9][0-9]* " "$tmp/server.log"
done
grep -Eq 'counter packets [1-9][0-9]* bytes [0-9]+ masquerade' "$tmp/server.log"
wait_marker exit-closed
echo 'Cloud gateway loss removed the client TUN and left no internet route.'
