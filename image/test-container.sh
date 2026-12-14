#!/usr/bin/env sh
# Try a container image of the node host on this computer, from first start
# to a node answering over HTTPS, without a public address and without
# asking a real certificate authority for anything.
#
#   test-container.sh IMAGE [--keep]
#
#   IMAGE    a loaded container image of this computer's own processor
#            architecture, for example fortis-node-os:COMMIT-aarch64
#   --keep   leave it running afterwards and print how to reach it
#
# FORTIS_TEST_NAME and FORTIS_TEST_PORT name a reusable lab and its local port.
# FORTIS_TEST_MODE is bundled (default), debug, candidate, or stable.
# Candidate tests also need FORTIS_TEST_RELEASE_DIR and FORTIS_TEST_PUBLIC_KEY.
# FORTIS_TEST_REPLACEMENT_IMAGE checks image replacement and rollback with one data volume.
#
# A stand-in certificate authority (the one the orchestrator's tests use)
# runs beside the container and shares its network, so the authority's check
# of port 80 arrives the way a real one does. Everything else is the image
# as it ships: first boot, the certificate request, the install of the node
# release inside, the node in its own container under its system call filter.
#
# An image of another architecture cannot be tested this way: the program
# that starts the node does not work under processor emulation.
set -eu
image=${1:?usage: test-container.sh IMAGE [--keep]}
keep=${2:-}
image_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tests=$(CDPATH='' cd -- "$image_dir/../tests" && pwd)
tools_image=python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
name=${FORTIS_TEST_NAME:-fortis-host-test-$$}
case "$name" in
  fortis-*) case "$name" in *[!A-Za-z0-9_.-]*) exit 2 ;; esac ;;
  *) echo 'The test name must start with fortis-.' >&2; exit 2 ;;
esac
port=${FORTIS_TEST_PORT:-}
case "$port" in *[!0-9]*) echo 'The test port must be numeric.' >&2; exit 2 ;; esac
mode=${FORTIS_TEST_MODE:-bundled}
release=
authority=$name-authority
node=$name-node
shared=$name-shared
data=$name-data
replacement=${FORTIS_TEST_REPLACEMENT_IMAGE:-}
rights='--cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE --security-opt apparmor=unconfined --cgroupns private'
label=org.fortisnet.test-lab=$name
owner=org.fortisnet.test-owner=$name-$$

set -- -e FORTIS_NATIVE_RELEASE_STORE=
case "$mode" in
  bundled) ;;
  debug) set -- "$@" -e FORTIS_NATIVE_AUTO_UPDATE=0 -e FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1 ;;
  candidate)
    release=${FORTIS_TEST_RELEASE_DIR:?set FORTIS_TEST_RELEASE_DIR to the signed package directory}
    public_key=${FORTIS_TEST_PUBLIC_KEY:?set FORTIS_TEST_PUBLIC_KEY to the test public key}
    for file in "$release/manifest" "$release/fortis-node" "$release/manifest.sig" "$public_key"; do
      [ -f "$file" ] || { echo "Missing test input: $file" >&2; exit 2; }
    done
    set -- "$@" -e FORTIS_NATIVE_AUTO_UPDATE=0 \
      -e FORTIS_NATIVE_RECOVERY_KEY=/usr/share/fortis/compat-public.pem \
      --mount "type=bind,source=$public_key,target=/usr/share/fortis/compat-public.pem,readonly"
    ;;
  stable)
    set -- -e FORTIS_NATIVE_BAKED_RELEASE= -e FORTIS_NATIVE_AUTO_UPDATE=1 \
      -e FORTIS_NATIVE_RELEASE_STORE=github:FortisNet/node -e FORTIS_NATIVE_CHANNEL=stable
    ;;
  *) echo "Unknown test mode: $mode" >&2; exit 2 ;;
esac

docker image inspect "$image" >/dev/null 2>&1 || { echo "No such image here: $image" >&2; exit 2; }
wanted=$(docker image inspect "$image" --format '{{.Architecture}}')
own=$(docker version --format '{{.Server.Arch}}')
[ "$wanted" = "$own" ] ||
  { echo "$image is built for $wanted and this computer's Docker runs $own: test it on a $wanted computer." >&2; exit 2; }
if [ -n "$replacement" ]; then
  if [ "$mode" != bundled ] || [ "$replacement" = "$image" ] ||
    [ "$(docker image inspect "$replacement" --format '{{.Architecture}}')" != "$own" ]; then
    echo 'Image replacement needs two distinct local images of this architecture in bundled mode.' >&2
    exit 2
  fi
fi
if [ "$mode" = debug ]; then
  docker run --rm --entrypoint /usr/sbin/fortis "$image" help | grep -q -- '--unsigned' ||
    { echo 'Debug labs need an image with fortis update --unsigned.' >&2; exit 2; }
fi

for name_in_use in "$node" "$authority"; do
  if docker container inspect "$name_in_use" >/dev/null 2>&1; then
    echo "A container named $name_in_use already exists." >&2
    exit 2
  fi
done
for volume in "$shared" "$data"; do
  if docker volume inspect "$volume" >/dev/null 2>&1; then
    echo "A volume named $volume already exists." >&2
    exit 2
  fi
done

cleanup() {
  for target in "$node" "$authority"; do
    if [ "$(docker container inspect --format '{{index .Config.Labels "org.fortisnet.test-owner"}}' "$target" 2>/dev/null)" = "${owner#*=}" ]; then
      docker rm -fv "$target" >/dev/null 2>&1 || true
    fi
  done
  for volume in "$shared" "$data"; do
    if [ "$(docker volume inspect --format '{{index .Labels "org.fortisnet.test-owner"}}' "$volume" 2>/dev/null)" = "${owner#*=}" ]; then
      docker volume rm "$volume" >/dev/null 2>&1 || true
    fi
  done
  if [ -n "${trust:-}" ]; then rm -f "$trust"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
docker volume create --label "$label" --label "$owner" "$shared" >/dev/null
[ "$(docker volume inspect --format '{{index .Labels "org.fortisnet.test-owner"}}' "$shared")" = "${owner#*=}" ]
docker volume create --label "$label" --label "$owner" "$data" >/dev/null
[ "$(docker volume inspect --format '{{index .Labels "org.fortisnet.test-owner"}}' "$data")" = "${owner#*=}" ]

# The stand-in authority. The node container joins this container's network,
# so 127.0.0.1 is the same place for both.
docker run -d --name "$authority" --label "$label" --label "$owner" -p "127.0.0.1:$port:443" -v "$shared:/shared" -v "$tests:/tests:ro" "$tools_image" sh -euc '
  exec python3 -c "
import sys, time
from pathlib import Path
sys.path.insert(0, \"/tests\")
from acme_fixture import Authority
from tls_ca import create_certificates
shared = Path(\"/shared\")
tls = shared / \"tls\"
tls.mkdir()
ca, certificate, key, _ = create_certificates(tls, \"IP:127.0.0.1\")
authority = Authority(shared / \"authority\", ca, tls / \"ca.key\", certificate, key, 80)
tls.chmod(0o755)
ca.chmod(0o644)
(shared / \"ca\").write_text(str(ca))
(shared / \"directory\").write_text(authority.url(\"/dir\"))
time.sleep(10 ** 7)
"' >/dev/null
attempts=0
until docker exec "$authority" test -s /shared/directory 2>/dev/null; do
  attempts=$((attempts + 1))
  [ "$attempts" -lt 60 ] || { echo 'The stand-in authority did not start:' >&2; docker logs "$authority" >&2; exit 1; }
  sleep 1
done
directory=$(docker exec "$authority" cat /shared/directory)
ca=$(docker exec "$authority" cat /shared/ca)
host_ca=$ca
if [ "$mode" = stable ]; then
  # Stable mode connects to both the local ACME fixture and public GitHub.
  system_ca=$(docker run --rm --entrypoint cat "$image" /etc/ssl/certs/ca-certificates.crt)
  test -n "$system_ca"
  host_ca=/shared/tls/combined-ca.pem
  printf '%s\n' "$system_ca" | docker exec -i "$authority" sh -ec     'cat /shared/tls/ca.pem - > "$1"; chmod 644 "$1"' ca-bundle "$host_ca"
fi
port=$(docker port "$authority" 443/tcp | sed -n 's/.*://p' | head -n 1)

start_node() {
  run_image=$1
  shift
  # The rights the README tells people to give it; FORTIS_TEST_RIGHTS tries others.
  # shellcheck disable=SC2086
  docker run -d --name "$node" --label "$label" --label "$owner" --network "container:$authority" ${FORTIS_TEST_RIGHTS:-$rights} --init --stop-timeout 240 \
    -v "$shared:/shared:ro" -v "$data:/var/lib/fortis" \
    -e FORTIS_HTTPS_IP=127.0.0.1 -e FORTIS_NATIVE_ACME_LOOPBACK=1 \
    -e "FORTIS_NATIVE_ACME_DIRECTORY=$directory" -e "FORTIS_NATIVE_TLS_CA=$host_ca" \
    -e FORTIS_NATIVE_REQUIRE_CLOCK=0 "$@" "$run_image" >/dev/null
}
start_node "$image" "$@"

trust=$(mktemp)
docker cp "$authority:$ca" "$trust" >/dev/null
wait_for_identity() {
  attempts=0
  while [ "$attempts" -lt 60 ]; do
    attempts=$((attempts + 1))
    sleep 3
    report=$(curl --silent --max-time 3 --cacert "$trust" "https://127.0.0.1:$port/health.json" || true)
    case "$report" in
      *'"status":200'*'"state":"serving"'*)
        identity=$(printf '%s\n' "$report" | sed -nE 's/.*"identity":\{"did":"(did:fortis:pq2:[0-9a-f]{128})","machine":"([0-9a-f]{32})"\}.*/\1 \2/p')
        if [ -n "$identity" ] && docker exec "$node" test -S /run/fortis-keys/node.sock; then return 0; fi
        ;;
    esac
  done
  return 1
}
if ! wait_for_identity; then
  echo 'FAILED: the node did not come up healthy with a DID over HTTPS. The container said:' >&2
  docker logs "$node" 2>&1 | tail -n 40 | uniq -c >&2
  # The orchestrator only knows that the container runtime refused. Ask the
  # runtime itself why, with the first bundle the orchestrator prepared.
  echo 'The container runtime, asked directly:' >&2
  docker exec "$node" sh -c '
    for bundle in /var/lib/fortis/state/run/*/; do
      [ -f "$bundle/config.json" ] || continue
      (cd "$bundle" && crun --root /tmp/crun-why run --no-new-keyring --no-pivot --bundle . why </dev/null 2>&1 | head -n 5)
      break
    done
    grep -E "^(CapEff|Seccomp):" /proc/self/status
    grep " /sys/fs/cgroup " /proc/mounts; cat /sys/fs/cgroup/cgroup.subtree_control' >&2 || true
  exit 1
fi
first_identity=$identity
first_attempts=$attempts
if [ "$mode" = candidate ]; then
  docker exec "$node" mkdir -m 700 /tmp/fortis-test-release
  for file in manifest manifest.sig fortis-node; do
    docker cp "$release/$file" "$node:/tmp/fortis-test-release/$file"
  done
  docker exec -e FORTIS_NATIVE_WAIT_LOCK=1 "$node" fortis update /tmp/fortis-test-release
fi
docker restart "$node" >/dev/null
if ! wait_for_identity || [ "$identity" != "$first_identity" ]; then
  echo 'FAILED: the node did not serve the same DID and machine ID after restart.' >&2
  docker logs "$node" 2>&1 | tail -n 30 >&2
  exit 1
fi
if [ -n "$replacement" ]; then
  docker stop "$node" >/dev/null
  docker rm "$node" >/dev/null
  start_node "$replacement" "$@"
  if ! wait_for_identity; then
    echo 'FAILED: the replacement image did not serve Node health over HTTPS.' >&2
    docker logs "$node" 2>&1 | tail -n 30 >&2
    exit 1
  fi
  if [ "$identity" != "$first_identity" ]; then
    echo 'FAILED: image replacement changed the Node identity.' >&2
    exit 1
  fi
  docker exec "$node" sh -ec '
    grep -qx container_os_updates=image-replacement /etc/fortis-image
    if command -v apk; then exit 1; fi
    test ! -d /etc/apk/keys
    printf "%s\n" replacement-write > /var/lib/fortis/.container-replacement-proof
  '
  docker stop "$node" >/dev/null
  docker rm "$node" >/dev/null
  start_node "$image" "$@"
  if ! wait_for_identity; then
    echo 'FAILED: the rollback image did not serve Node health over HTTPS.' >&2
    docker logs "$node" 2>&1 | tail -n 30 >&2
    exit 1
  fi
  if [ "$identity" != "$first_identity" ]; then
    echo 'FAILED: image rollback changed the Node identity.' >&2
    exit 1
  fi
  docker exec "$node" grep -qx replacement-write /var/lib/fortis/.container-replacement-proof
  echo 'Image replacement and rollback preserved Node identity and the replacement write.'
fi
did=${identity%% *}
if [ "$mode" = candidate ] || [ "$mode" = stable ]; then
  node_report=$(curl --silent --fail --max-time 5 --cacert "$trust" "https://127.0.0.1:$port/node.json")
  history=$(docker exec "$node" cat /var/lib/fortis/state/deployment/public/history-0.json)
  python3 - "$node_report" "$history" "${release:-}" <<'PY'
import json
from pathlib import Path
import sys

running = json.loads(sys.argv[1])["running"]
records = json.loads(sys.argv[2])["records"]
assert any(record["sha256"] == running["sha256"] and record["signatureVerified"]
           for record in records), "running release was not recorded as signed"
if sys.argv[3]:
    expected = dict(line.split("=", 1) for line in (Path(sys.argv[3]) / "manifest").read_text().splitlines())
    assert all(running[field] == expected[field] for field in ("version", "sha256")), running
print("Signed node:", running["version"], running["sha256"])
PY
fi
page=$(curl --silent --fail --max-time 5 --cacert "$trust" "https://127.0.0.1:$port/")
case "$page" in *"$did"*) ;; *) echo 'FAILED: the DID is missing from the status page.' >&2; exit 1 ;; esac
rm -f "$trust"
filtered=$(docker exec "$node" sh -c 'grep -l "^Seccomp:.2" /proc/[0-9]*/status 2>/dev/null | wc -l')
[ "$filtered" -ge 1 ] || { echo 'FAILED: no process runs under the system call filter.' >&2; exit 1; }
echo "PASSED after about $((first_attempts * 3)) s on first boot"
docker exec "$node" sed -n '1,3p' /etc/fortis-image
docker exec "$node" sed -n 's/^source_commit=/Node source commit: /p' \
  /var/lib/fortis/state/app/current/manifest
printf '%s\n' "$report" | sed -n 's/.*\("runsIn":"[a-z]*"\).*/\1/p'
printf '%s\n' "$report" | sed -n 's/.*"node":{"state":"\([a-z]*\)","version":"\([^"]*\)".*/node \1, version \2/p'
echo "node process under the system call filter: yes"
echo "DID on the status page and unchanged after restart: $did"
docker logs "$node" 2>&1 | grep -v 'Page server not started' | head -n 8
if [ "$keep" = --keep ]; then
  trap - EXIT HUP INT TERM
  echo "Left running. Page: https://127.0.0.1:$port/ (its certificate is from the stand-in authority, so a browser will warn)."
  echo "Remove with: docker rm -fv $node $authority && docker volume rm $shared $data"
fi
