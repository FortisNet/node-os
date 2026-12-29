#!/bin/sh
# Exercise the TCP accelerator switch with real PID 1. The gateway, nft and the
# boot job are stubs, so no kernel support or gateway package is needed.
set -eu
cd "$(dirname "$0")/../.."
image=${BUILDER:-fortis-kernel-toolchain-qualification:20261202}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/fortiswired" <<'STUB'
#!/bin/sh
echo "$1" >>/run/started
if test "$1" = --accelerate && test -e /run/old-package; then exit 1; fi
exec sleep 1000
STUB
cat >"$tmp/nft" <<'STUB'
#!/bin/sh
cat >/run/batch
if test -e /run/no-tproxy && grep -q tproxy /run/batch; then exit 1; fi
cp /run/batch /run/rules
STUB
printf '#!/bin/sh\ntouch /run/booted\n' >"$tmp/vm-start.sh"
chmod 755 "$tmp" "$tmp"/*
docker run --rm --network none --cap-drop ALL --user "$(id -u):$(id -g)" \
  -v "$PWD/image/kernel:/src:ro" -v "$tmp:/out" "$image" \
  g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -static-pie /src/fortis-init.cpp -o /out/init

# scenario NAME MODE SETUP CHECK
scenario() {
  id=$(docker run -d --network none --sysctl net.ipv4.ip_forward=1 --cap-drop ALL --cap-add KILL \
    -e MODE="$2" -e SETUP="$3" -v "$tmp:/fixture:ro" "$image" sh -ec '
      mkdir -p /etc/fortis /usr/libexec/fortis /usr/sbin /var/log /var/lib/fortis/fortiswire
      cp /fixture/fortiswired /fixture/vm-start.sh /usr/libexec/fortis/
      cp /fixture/nft /usr/sbin/nft
      echo "$MODE 10.10.0.1 10.10.0.2" >/var/lib/fortis/fortiswire/gateway.conf
      touch /etc/fortis/fortiswire.enabled
      eval "$SETUP"
      exec /fixture/init
    ')
  result=0
  if docker exec -e CHECK="$4" "$id" sh -ec '
    off=/etc/fortis/fortiswire.accelerator-off
    up() { for p in /proc/[0-9]*; do if tr "\0" " " 2>/dev/null <"$p/cmdline" | grep -q "^sleep"; then echo; fi; done | wc -l; }
    started() { grep -c -- "$1" /run/started || true; }
    rules() { grep -c tproxy /run/rules || true; }
    for i in $(seq 1 30); do test ! -e /run/started || break; sleep 1; done
    sleep 12
    eval "$CHECK"
  '; then echo "PASS $1"; else
    echo "FAIL $1" >&2
    docker exec "$id" sh -c 'cat /run/started; grep -c tproxy /run/rules' >&2 || true
    docker logs "$id" >&2
    result=1
  fi
  docker rm -f "$id" >/dev/null
  return "$result"
}

# shellcheck disable=SC2016  # The checks run inside the containers.
{
  scenario 'on by default, off and on again' exit : '
    test "$(rules)" = 1; test "$(up)" = 2
    touch $off; sleep 3; test "$(up)" = 1; test "$(started --gateway)" = 1
    rm $off; sleep 8; test "$(up)" = 2; test "$(started --gateway)" = 1' &
  a=$!
  scenario 'turned off before the start' exit 'touch /etc/fortis/fortiswire.accelerator-off' '
    test "$(rules)" = 0; test "$(up)" = 1; test "$(started --accelerate)" = 0' &
  b=$!
  scenario 'rejected rules keep the gateway up' exit 'touch /run/no-tproxy' '
    test "$(rules)" = 0; grep -q masquerade /run/rules
    test "$(up)" = 1; test "$(started --gateway)" = 1; test "$(started --accelerate)" = 0' &
  c=$!
  scenario 'older package is not retried at once' exit 'touch /run/old-package' '
    test "$(up)" = 1; test "$(started --gateway)" = 1; test "$(started --accelerate)" = 1' &
  d=$!
  scenario 'private links do not use it' private : '
    test "$(up)" = 1; test "$(started --accelerate)" = 0' &
  e=$!
}
failed=0
for job in $a $b $c $d $e; do wait "$job" || failed=1; done
exit "$failed"
