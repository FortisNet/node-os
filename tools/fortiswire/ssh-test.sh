#!/bin/sh
# OpenSSH over docker exec stdin. No published ports or real SSH credentials.
set -eu
test "$#" = 3
pkg=$(cd "$1" && pwd)
runtime=$(cd "$2" && pwd)
os=$3
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
id=
cleanup() {
  if test -n "$id"; then docker rm -f "$id" >/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
tools=$PWD/tools/fortiswire
probe=$tools/managed_probe.py
issuer=$PWD/../fortiswire/vpn/tests/credentials.sh
cd "$tmp"
sh "$issuer"
ssh-keygen -qt ed25519 -N '' -f gateway.identity
ssh-keygen -qt ed25519 -N '' -f host
echo 127.0.0.1 >admin.ip
printf '127.0.0.1 %s\n' "$(cat host.pub)" >gateway.hosts
printf 'restrict,command="doas -n /usr/libexec/fortis/fortiswired --manage" %s\n' "$(cat gateway.identity.pub)" >authorized
id=$(docker run --rm -d --network none --entrypoint /bin/busybox \
  -v "$runtime/usr/sbin/sshd:/usr/sbin/sshd:ro" -v "$runtime/usr/lib/ssh:/usr/lib/ssh:ro" \
  -v "$pkg/fortiswired:/usr/libexec/fortis/fortiswired:ro" "$os" sleep 180)
for file in authorized host ca.pem server.pem server.key; do
  # Destination is in a separate container filesystem.
  # shellcheck disable=SC2094
  docker exec -i "$id" sh -ec 'umask 077; cat > "/$1"' sh "$file" < "$file"
done
docker exec "$id" sh -ec '
  adduser -D fortis
  sed -i "s/^fortis:!:/fortis:*:/" /etc/shadow
  chmod 644 /authorized
  mkdir -p /etc/ssh /var/empty /etc/doas.d
  echo "permit nopass fortis as root cmd /usr/libexec/fortis/fortiswired args --manage" >/etc/doas.d/fortis.conf
  cat >/etc/ssh/sshd_config <<EOF
HostKey /host
AuthorizedKeysFile /authorized
AuthenticationMethods publickey
PermitRootLogin no
AllowUsers fortis
DisableForwarding yes
PermitTTY no
EOF
  d=/var/lib/fortis/fortiswire
  mkdir -p "$d"
  chmod 711 "$d"
  mv /ca.pem /server.pem /server.key "$d/"
  echo "exit 127.0.0.1 127.0.0.2" > "$d/gateway.conf"
  /usr/sbin/sshd -t
'
if test "${FW_STACK_TEST:-0}" = 1; then
  python3 -B "$tools/service/check.py" "$id"
  exit
fi
# Inject only the transport for the test. Keep the issuer's pinned hosts file,
# SSH identity, account, remote command and response checks unchanged.
SSH_BIN=$(command -v ssh)
CONTAINER=$id
export SSH_BIN CONTAINER
cat >ssh <<'WRAPPER'
#!/bin/sh
exec "$SSH_BIN" -o "ProxyCommand=docker exec -i $CONTAINER /usr/sbin/sshd -ie" "$@"
WRAPPER
chmod 700 ssh
export PATH="$tmp:$PATH"
python3 -B "$probe" ssh 127.0.0.1 grant
cp gateway.hosts trusted
: >gateway.hosts
if python3 -B "$probe" ssh 127.0.0.1 revoke 2>/dev/null; then exit 1; fi
mv trusted gateway.hosts
python3 -B "$probe" ssh 127.0.0.1 revoke
