#!/bin/sh
# Exercise the TCP accelerator switch with real PID 1. The gateway, nft and the
# boot job are stubs, so no kernel support or gateway package is needed.
# With COVERAGE=1 it also fails unless the scenarios and the rules test reach
# every line of vpn-firewall.hpp, of vpn_accelerator.h, of PID 1's forwarding and of the switch.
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
if test -e /run/no-clear && ! grep -q "add rule" /run/batch; then exit 1; fi
if test -e /run/no-tproxy && grep -q tproxy /run/batch; then exit 1; fi
cp /run/batch /run/rules
STUB
cat >"$tmp/native-controller" <<'STUB'
#!/bin/sh
echo "$2" >>/run/started
exec sleep 1000
STUB
printf '#!/bin/sh\ntouch /run/booted\n' >"$tmp/vm-start.sh"
chmod 755 "$tmp" "$tmp"/*
build() {
  docker run --rm --network none --cap-drop ALL --tmpfs /tmp:exec,mode=1777 --user "$(id -u):$(id -g)" \
    -v "$PWD:/src:ro" -v "$tmp:/out" -w /src "$image" sh -ec "$1"
}
mkdir "$tmp/coverage"
if test "${COVERAGE:-0}" = 1; then
  # PID 1 ends in reboot(). Here it writes its counters instead.
  cat >"$tmp/reboot.cpp" <<'STUB'
#include <unistd.h>
extern "C" void __gcov_dump();
extern "C" int __wrap_reboot(int) { __gcov_dump(); _exit(0); }
STUB
  # shellcheck disable=SC2016  # Expanded in the container.
  build 'g++ -std=c++23 -O0 --coverage -fPIE -static-pie -Wl,--wrap=reboot image/kernel/fortis-init.cpp /out/reboot.cpp -o /out/init
    wrap=; for call in fstat memfd_create lseek dup2 waitpid execl _exit; do wrap="$wrap -Wl,--wrap=$call"; done
    g++ -std=c++23 -O0 --coverage -DFORTIS_COVERAGE tests/vpn_firewall_rules_test.cpp $wrap -o /out/rules
    /out/rules
    g++ -std=c++23 -O0 --coverage -Ilib tests/vpn_accelerator_test.cpp -o /out/switch
    /out/switch'
else
  build 'g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -fPIE -static-pie image/kernel/fortis-init.cpp -o /out/init'
fi

# scenario NAME MODE SETUP CHECK [DOCKER OPTION]...
scenario() {
  name=$1 mode=$2 setup=$3 check=$4
  shift 4
  counters=$(mktemp -d "$tmp/coverage/XXXXXX")
  chmod 777 "$counters"  # PID 1 has no capabilities to write elsewhere
  id=$(docker run -d --network none --sysctl net.ipv4.ip_forward=1 --cap-drop ALL --cap-add KILL "$@" \
    -e MODE="$mode" -e SETUP="$setup" -e GCOV_PREFIX=/coverage -e GCOV_PREFIX_STRIP=99 \
    -v "$tmp:/fixture:ro" -v "$counters:/coverage" "$image" sh -ec '
      mkdir -p /etc/fortis /usr/libexec/fortis /usr/sbin /var/log /var/lib/fortis/fortiswire
      cp /fixture/fortiswired /fixture/native-controller /fixture/vm-start.sh /usr/libexec/fortis/
      cp /fixture/nft /usr/sbin/nft
      echo "$MODE 10.10.0.1 10.10.0.2" >/var/lib/fortis/fortiswire/gateway.conf
      touch /etc/fortis/fortiswire.enabled
      eval "$SETUP"
      exec /fixture/init
    ')
  result=0
  if docker exec -e CHECK="$check" "$id" sh -ec '
    off=/etc/fortis/fortiswire.accelerator-off
    up() { for p in /proc/[0-9]*; do if tr "\0" " " 2>/dev/null <"$p/cmdline" | grep -q "^sleep"; then echo; fi; done | wc -l; }
    started() { grep -c -- "$1" /run/started || true; }
    rules() { grep -c tproxy /run/rules || true; }
    for i in $(seq 1 30); do test ! -e /run/booted || break; sleep 1; done
    sleep 12
    eval "$CHECK"
  '; then echo "PASS $name"; else
    echo "FAIL $name" >&2
    docker exec "$id" sh -c 'cat /run/started; grep -c tproxy /run/rules' >&2 || true
    docker logs "$id" >&2
    result=1
  fi
  docker stop -t 20 "$id" >/dev/null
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
  scenario 'turned off before the start, then on' exit 'touch /etc/fortis/fortiswire.accelerator-off' '
    test "$(rules)" = 1; test "$(up)" = 1; test "$(started --accelerate)" = 0
    rm $off; sleep 8; test "$(up)" = 2; test "$(started --gateway)" = 1' &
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
  scenario 'forwarding is restored afterwards' exit : '
    test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1; test "$(up)" = 2
    rm /etc/fortis/fortiswire.enabled; sleep 8
    test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0; test "$(up)" = 0; test "$(rules)" = 0' \
    --sysctl net.ipv4.ip_forward=0 --cap-add NET_ADMIN --security-opt systempaths=unconfined --security-opt apparmor=unconfined &
  f=$!
  scenario 'no gateway without forwarding' exit : '
    test "$(up)" = 0; test ! -e /run/started; test "$(rules)" = 0' --sysctl net.ipv4.ip_forward=0 &
  g=$!
  scenario 'no gateway with an invalid profile' other : 'test "$(up)" = 0; test ! -e /run/started' &
  h=$!
  scenario 'failed cleanup is repeated before a restart' exit : '
    touch /run/no-clear; pkill -KILL -o sleep || kill -9 $(pgrep -o sleep); sleep 9
    test "$(started --gateway)" = 1
    rm /run/no-clear; sleep 9; test "$(started --gateway)" = 2; test "$(up)" = 2' &
  i=$!
  scenario 'access lists only beside a gateway with their key' exit : '
    key=/var/lib/fortis/fortiswire/lease.pub
    test "$(started access-lists)" = 0; test "$(up)" = 2
    touch $key; sleep 3; test "$(started access-lists)" = 1; test "$(up)" = 3
    rm $key; sleep 3; test "$(up)" = 2; test "$(started --gateway)" = 1
    touch $key; sleep 8; test "$(up)" = 3
    rm /etc/fortis/fortiswire.enabled; sleep 4; test "$(up)" = 0; test "$(started access-lists)" = 2' &
  j=$!
}
failed=0
for job in $a $b $c $d $e $f $g $h $i $j; do wait "$job" || failed=1; done
if test "${COVERAGE:-0}" = 1 && test "$failed" = 0; then
  # shellcheck disable=SC2016  # Expanded in the container.
  build 'cd /out && for file in *init*.gcno; do for run in coverage/*/; do cp "$file" "$run"; done; done
    cd /src && gcov -t /out/coverage/*/*.gcda /out/*rules*.gcda /out/*switch*.gcda 2>/dev/null >/out/report'
  awk -F: '
    $3 == "Source" { file = $4; sub(/.*\//, "", file); part = 0; next }
    { line = $2 + 0; text = $0; sub(/^[^:]*:[^:]*:/, "", text) }
    !line { next }
    file == "fortis-init.cpp" && text ~ /^class Forwarding/ { part = 1 }
    file == "fortis-init.cpp" && text ~ /^};/ { part = 0 }
    file != "vpn-firewall.hpp" && file != "vpn_accelerator.h" && !(file == "fortis-init.cpp" && (part || text ~ /[aA]ccelerat/)) { next }
    { count = $1; gsub(/[ *]/, "", count); key = file ":" line }
    count == "-" { next }
    { seen[key] = text }
    count !~ /^[#=]/ { hit[key] = 1 }
    END {
      for (key in seen) { ++all; if (!(key in hit)) { ++missed; print "not tested: " key " " seen[key] } }
      printf "TCP accelerator in Node OS: %d of %d executable lines tested\n", all - missed, all
      exit missed || !all
    }' "$tmp/report" || failed=1
fi
exit "$failed"
