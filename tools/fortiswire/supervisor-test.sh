#!/bin/sh
# Exercise real PID 1 and the managed binary with only loopback and a stub boot job.
set -eu
test "$#" = 1
pkg=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."
image=${BUILDER:-fortis-kernel-toolchain-qualification:20261202}
tmp=$(mktemp -d)
id=
cleanup() {
  if test -n "$id"; then docker rm -f "$id" >/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
issuer=$PWD/../fortiswire/vpn/tests/credentials.sh
(cd "$tmp"; sh "$issuer")
id=$(docker run -d --network none --sysctl net.ipv4.ip_forward=0 --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add KILL \
  -v "$PWD/image/kernel/fortis-init.cpp:/src.cpp:ro" -v "$pkg:/pkg:ro" -v "$tmp:/fixture:ro" \
  "$image" sh -ec '
    g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -static-pie -fstack-protector-strong \
      -Wl,-z,relro,-z,now -s /src.cpp -o /init
    d=/var/lib/fortis/fortiswire
    mkdir -p /etc/fortis /usr/libexec/fortis /var/log "$d"
    chmod 711 "$d"
    cp /fixture/server.key /fixture/server.pem /fixture/ca.pem "$d"
    chmod 600 "$d/server.key"
    echo "private 127.0.0.1 127.0.0.2" > "$d/gateway.conf"
    cp /pkg/fortiswired /usr/libexec/fortis/
    printf "#!/bin/sh\\ntouch /run/booted\\n" >/usr/libexec/fortis/vm-start.sh
    chmod +x /usr/libexec/fortis/vm-start.sh
    exec /init
  ')
docker exec "$id" sh -ec '
  for i in $(seq 1 45); do test ! -e /run/booted || break; sleep 1; done
  test -e /run/booted
  broker() {
    for pid in $(cat /proc/1/task/1/children); do
      if test "$(cat /proc/$pid/comm 2>/dev/null)" = fortiswired; then echo "$pid"; return; fi
    done
  }
  running() {
    for i in $(seq 1 12); do
      pid=$(broker)
      if test -n "$pid" && grep -q ":A0F2 " /proc/net/udp; then echo "$pid"; return; fi
      sleep 1
    done
    cat /var/log/fortiswire.log >&2
    exit 1
  }
  sleep 2
  test -z "$(broker)"
  touch /etc/fortis/fortiswire.enabled
  old=$(running)
  kill -KILL "$old"
  sleep 2
  test -z "$(broker)"
  new=$(running)
  test "$new" != "$old"
  rm /etc/fortis/fortiswire.enabled
  sleep 8
  test -z "$(broker)"
  ! grep -q ":A0F2 " /proc/net/udp || exit 1
  test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0
  # Docker keeps /proc/sys read-only here, so an exit gateway must stay off.
  echo "exit 127.0.0.1 127.0.0.2" >/var/lib/fortis/fortiswire/gateway.conf
  touch /etc/fortis/fortiswire.enabled
  sleep 8
  test -z "$(broker)"
  ! grep -q ":A0F2 " /proc/net/udp || exit 1
  rm /etc/fortis/fortiswire.enabled
  echo "Verified disabled startup, opt-in, restart backoff, shutdown and refusal without forwarding."
' || { docker logs "$id" >&2; exit 1; }
