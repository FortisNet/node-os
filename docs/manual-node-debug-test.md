# Test a node build from your checkout

Use this exercise to try a change you made in `node/`, such as a new service
page or API endpoint. You will compile a Linux executable, copy it and its
manifest to a test Node OS, then ask Node OS to install the build. You can do
the entire exercise on your computer with Docker. If someone has provided a
separate test server, the SSH section shows how to send the same files there.

`fortis update --unsigned` is for debugging code you built and trust. It is off
by default and needs an administrator to enable it. A **manifest** is a small
text file that identifies the build and records the size and SHA-256 fingerprint
of its executable. The fingerprint lets Node OS check that the copied file
matches the manifest. The signing step is skipped in this exercise, so the
fingerprint alone cannot tell you who built it. Use a disposable host and test
data. Keep normal release signature verification on for public nodes.

## Quick Docker lab

Keep the two repositories side by side. From the `node-os` checkout, run
the commands below with Docker running. `up` builds the host from this
checkout and starts a loopback HTTPS lab. `update` builds the neighboring
`node` checkout and installs the package in that same lab.

```sh
python3 tools/dev-lab.py up
python3 tools/dev-lab.py update
python3 tools/dev-lab.py status
```

Open the address printed by `status`. The default is
[`https://127.0.0.1:18443`](https://127.0.0.1:18443/). The lab has its own
certificate authority, so your browser may show a local certificate warning.
The script verifies HTTPS against the lab CA and compares the version and
executable hash reported by the running node with the package you uploaded.

- Use `up --port 18444` to choose another free port.
- Use `up --image fortis-node-os:dev` to reuse a loaded image that supports
  the unsigned debug command.
- Use `update --source /path/to/node` with another checkout or
  `update --release /path/to/package` with an existing executable and manifest.
- Use `--name fortis-second` before each command to keep two labs separate.
- Run `python3 tools/dev-lab.py down` to remove the lab and its test data.
  Leave it running to keep testing the same host.

Continue below to do the build and transfer by hand, or jump to
[the SSH upload](#5-upload-over-ssh-to-a-test-server) for a remote test host.

## 1. Prepare your computer and choose the target

You need Git, Docker with its engine running, Make, Python 3, and curl. For a
remote test you also need `ssh`, `scp`, and an administrator account on the
test host. Put the `node` and `node-os` checkouts side by side. Open a terminal
in the directory containing both and keep it open so it remembers the variables
you set. The `node` checkout can contain uncommitted changes.

```sh
ls node/README.md node-os/README.md
ROOT="$PWD"
git -C "$ROOT/node" status --short --branch
docker version
```

`docker version` should show both **Client** and **Server**. If you see only
the client or a connection error, start Docker and try again. For local Docker,
run `docker version --format '{{.Server.Arch}}'` and set `ARCH` using the table.
For a remote host, log in as shown in [step 5](#5-upload-over-ssh-to-a-test-server)
and run `uname -m` on the server first. If the server runs Docker, use its
`docker version` result. Then return to your local terminal to set `ARCH`.

| Docker reports | `uname -m` reports | Run on your build computer |
| --- | --- | --- |
| `arm64` | `aarch64` | `ARCH=aarch64` |
| `amd64` | `x86_64` | `ARCH=x86_64` |

Use a Docker host with the same CPU architecture for the full exercise. The
Node OS test starts a second container inside Docker, and that container
runtime needs native execution.

## 2. Build a Linux executable and its manifest

From your local terminal, choose a new version label and run the repository's
builder. A new label matters because Node OS treats a given version as one
fixed build. If you change the code and build again, use a new label.

```sh
VERSION="local-debug-$(date -u +%Y%m%dT%H%M%SZ)-$$"
(
  cd "$ROOT/node" &&
  { python3 scripts/native_release.py --check-inputs || make lean-verify; } &&
  ./scripts/build-native-release.sh "$VERSION" "$ARCH"
)
```

The builder reuses a passing verification report for the current inputs if
one exists. Otherwise `make lean-verify` runs the build checks and linter in
Docker first. If a check fails, fix it and run the block again. The Docker
builder compiles a static Linux executable with the required runtime options,
even when your computer is a Mac. Wait for `Unsigned release:` and the path
before you continue. The first run can take several minutes. Node OS launches
the executable for you later and provides its sandbox, storage, and sockets.

```sh
RELEASE="$ROOT/node/dist/native-releases/$VERSION/$ARCH"
ls -lh "$RELEASE/fortis-node" "$RELEASE/manifest"
grep -E '^(version|architecture|sha256|bytes|source_commit)=' "$RELEASE/manifest"
```

Keep these two files together. `fortis-node` is the program. `manifest` is the
file Node OS reads to check it. `source_commit=unknown` is expected when the
verified source has uncommitted changes. Keep the manifest unchanged and save
the version and fingerprint for your test notes. If you build again, set
`RELEASE` again so you copy the new files.

## 3. Start a local Node OS in Docker

Use a `node-os` checkout that includes `fortis update --unsigned`. These
commands build the host image from that checkout and start a separate lab
with its own test certificate authority. The test script starts the signed
bundled node first and checks its HTTPS health and identity. This gives you a
known working version before you try your build.

```sh
(
  cd "$ROOT/node-os" &&
  ./image/build-dev-image.sh fortis-node-os:debug-lab &&
  ./image/test-container.sh fortis-node-os:debug-lab --keep
)
```

Wait for `PASSED` and `Left running`. The script prints the HTTPS address and a
cleanup command with the names of both containers and the volume. Copy those
values from your output into the assignments below. The values here are an
example. `--keep` leaves the lab running after the smoke test exits.

```sh
LAB_NODE=fortis-host-test-12345-node
LAB_CA=fortis-host-test-12345-authority
LAB_VOLUME=fortis-host-test-12345-shared
LAB_URL=https://127.0.0.1:54321
docker ps --filter "name=$LAB_NODE"
docker exec "$LAB_NODE" fortis help | grep -- --unsigned
docker exec -it "$LAB_NODE" fortis
```

Press `q` to leave the Fortis menu. `docker exec` runs a command inside the
already running container. To open a shell and type several commands there,
run `docker exec -it "$LAB_NODE" sh`. Type `exit` to return to your computer's
terminal. For local Docker this serves the same purpose as an SSH login.

Copy the lab's public certificate to your computer so curl can verify HTTPS.
The browser can warn about this lab certificate. The curl commands below
trust just this certificate for the request.

```sh
LAB_FILES=$(mktemp -d)
docker cp "$LAB_CA:/shared/tls/ca.pem" "$LAB_FILES/ca.pem"
curl -fsS --cacert "$LAB_FILES/ca.pem" "$LAB_URL/health.json" | python3 -m json.tool
```

## 4. Copy the files into Docker and install

The test script started a signed release. Check the update setting and switch
off automatic updates for the lab so the selected build stays in place while
you test. Use a root shell inside this container to enable the debug option.

```sh
docker exec "$LAB_NODE" fortis auto-update status
docker exec "$LAB_NODE" fortis auto-update off
docker exec -it "$LAB_NODE" sh
```

Inside the container, run `vi /etc/fortis/orchestrator.conf`. Open the file,
find `FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES` if it is already there,
and move the cursor to that line. Press `c` twice to replace it. If the entry
is missing, press `Esc`, then `G` and `o` to open a new line at the end. Type
the line below, press `Esc`, and type `:wq` followed by Enter to save and exit.
Keep exactly one entry.

```text
FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1
```

Still inside Docker, confirm the value and file permissions. Node OS requires
this configuration to be owned by the administrator with mode `0600`, which
appears as `-rw-------`. Then leave the container shell.

```sh
grep '^FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=' /etc/fortis/orchestrator.conf
ls -l /etc/fortis/orchestrator.conf
exit
```

Back in your computer's terminal, make a new upload folder inside Docker and
copy the two files. The `container:/path` syntax tells `docker cp` which side
of the transfer is inside the container. Quote both paths as shown.

```sh
UPLOAD="/tmp/$VERSION"
docker exec "$LAB_NODE" mkdir -m 700 "$UPLOAD"
docker cp "$RELEASE/fortis-node" "$LAB_NODE:$UPLOAD/fortis-node"
docker cp "$RELEASE/manifest" "$LAB_NODE:$UPLOAD/manifest"
docker exec "$LAB_NODE" ls -lh "$UPLOAD"
docker exec -e FORTIS_NATIVE_WAIT_LOCK=1 "$LAB_NODE" \
  fortis update --unsigned "$UPLOAD"
```

Wait for `Accepted unsigned debug release` followed by your version and hash.
Node OS verifies the file, runs a short preflight launch, backs up data from
the current worker if one is running, then observes the new worker before
accepting it. Allow at least 30 seconds for observation. The wait-lock setting
allows the command to wait while the supervisor is using the update lock.
Continue to [step 6](#6-check-the-version-and-test-your-change).

## 5. Upload over SSH to a test server

Use this route if Node OS is on a separate test server. Ask the person who
created the server for its address, the SSH login user, and the SSH server key
fingerprint. A Node OS disk image normally uses the account `alpine`, with
its SSH public key supplied when the machine was created. A remote Docker
machine uses its own login account. You need the matching private key on
your computer. The commands below assume port 22. `ssh` opens a terminal on
the other computer. `scp` uses the same connection to copy files. Keep the
private key on your own computer.

### Log in

In your local terminal, replace the example values. Compare the fingerprint
SSH presents on the first connection to the one supplied by your test host
administrator before accepting it.

```sh
SSH_HOST=203.0.113.10
SSH_USER=alpine
SSH_KEY="$HOME/.ssh/id_ed25519"
SSH_TARGET="$SSH_USER@$SSH_HOST"
ssh -i "$SSH_KEY" -o IdentitiesOnly=yes "$SSH_TARGET"
```

`-i` chooses the key file. `IdentitiesOnly=yes` tells SSH to use that identity.
If the server uses a different port, add `-p PORT` to each `ssh` command and
`-P PORT` to each `scp` command. At the remote prompt, run `whoami`, `hostname`,
and `uname -m` to confirm where you are. On a Node OS disk image, try
`doas fortis status` and `fortis help | grep -- --unsigned`. `doas` runs the one
command with administrator permissions. On a remote Docker machine, use
`docker ps` and check `docker exec CONTAINER fortis help | grep -- --unsigned`
after replacing `CONTAINER` with the test container name. Enter `exit` to
return to your local terminal before copying the files.

### Transfer the two files

Complete [step 2](#2-build-a-linux-executable-and-its-manifest) for the server's
architecture. Run this block on your build computer. The first command creates
a fresh upload directory in your SSH account's home and saves its remote path
in the local `REMOTE_UPLOAD` variable. The next command copies both files over
SSH. The colon after the server name marks the remote destination.

```sh
REMOTE_UPLOAD=$(ssh -i "$SSH_KEY" -o IdentitiesOnly=yes "$SSH_TARGET" \
  'mktemp -d "$HOME/fortis-upload.XXXXXX"')
printf 'Remote upload folder: %s\n' "$REMOTE_UPLOAD"
scp -i "$SSH_KEY" -o IdentitiesOnly=yes \
  "$RELEASE/fortis-node" "$RELEASE/manifest" "$SSH_TARGET:$REMOTE_UPLOAD/"
```

Copy the printed folder path, then log in again using the `ssh` command
above. Your remote shell has its own variables. Set `UPLOADED` there using
the actual path from your output and check the files arrived.

```sh
UPLOADED=/home/alpine/fortis-upload.ABC123
ls -lh "$UPLOADED/fortis-node" "$UPLOADED/manifest"
grep -E '^(version|architecture|sha256)=' "$UPLOADED/manifest"
```

### Install on the remote host

For a **Node OS disk image or VM**, save the current signed release's path
before installing. Keep it in your notes for cleanup. Disable auto-update for
the test and enable the opt-in by editing the file with `doas vi`, following the
same edit and `0600` permission check as in [step 4](#4-copy-the-files-into-docker-and-install).

```sh
doas fortis auto-update status
doas readlink -f /var/lib/fortis/state/app/current
doas fortis auto-update off
doas vi /etc/fortis/orchestrator.conf
doas grep '^FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=' /etc/fortis/orchestrator.conf
doas ls -l /etc/fortis/orchestrator.conf
```

Create a private administrator-owned staging folder. The following commands
copy the executable and manifest from your SSH account's upload directory to
that staging folder and ask Node OS to install them.

```sh
STAGING=$(doas mktemp -d /tmp/fortis-debug.XXXXXX)
doas install -m 0555 "$UPLOADED/fortis-node" "$STAGING/fortis-node"
doas install -m 0444 "$UPLOADED/manifest" "$STAGING/manifest"
doas env FORTIS_NATIVE_WAIT_LOCK=1 fortis update --unsigned "$STAGING"
doas fortis status
```

For **Node OS running in Docker on the remote machine**, keep the SSH session
open and perform [step 4](#4-copy-the-files-into-docker-and-install) on that
machine. Set `LAB_NODE` to the name of its test container and `RELEASE` to
`"$UPLOADED"`. After opening and leaving the container shell, set `VERSION`
on the SSH host with `VERSION=$(sed -n 's/^version=//p' "$RELEASE/manifest")`.
Then run the `docker cp` and `fortis update --unsigned` block. This transfers
the files a second time, from the remote machine into its container. For
HTTPS checks, use the address and certificate supplied by the test host
administrator, or run curl on the remote machine if the lab binds only to its
loopback address.

## 6. Check the version and test your change

For local Docker, run the following from your computer. On a remote host
substitute the test server's HTTPS URL. If the server uses a private test
authority, point `--cacert` at that authority's
public certificate. Hosts with a publicly trusted certificate can use curl's
default trust store by omitting `--cacert` and its path.

```sh
curl -fsS --cacert "$LAB_FILES/ca.pem" "$LAB_URL/healthz"
curl -fsS --cacert "$LAB_FILES/ca.pem" "$LAB_URL/node.json" | python3 -m json.tool
grep -E '^(version|sha256)=' "$RELEASE/manifest"
```

- Confirm `/healthz` succeeds and `running.version` and `running.sha256` in
  `/node.json` match your local manifest. This tells you the server is running
  your build.
- Open the HTTPS address printed by the Docker lab and try the feature you
  changed. For a service page, try `/networks` or `/prices`. For API work,
  open `/docs`, find the operation, and send a test request with the expected
  inputs. If the docs show an execute button, you can run the operation there.
  Save the request, expected result, and actual result. A `401` from a
  protected endpoint means the request needs a valid device credential.
- If you are testing a restart, note the DID on the landing page, run
  `docker restart "$LAB_NODE"`, and repeat the health, version and hash
  checks once the service answers. The DID should stay the same. Leave the
  debug opt-in enabled while the unsigned build is selected.
- Node OS records this deployment as `signatureVerified: false`. On a fresh
  Docker lab you can see it with `docker exec "$LAB_NODE" cat /var/lib/fortis/state/deployment/public/history-0.json`.

| Problem | What to check |
| --- | --- |
| The updater prints a usage error for `--unsigned` | Check `fortis help` in the target environment. Rebuild the image from a checkout that includes the command if needed. |
| The updater says unsigned local releases require opt-in | Check the setting and the `0600` permissions on the target, inside the container if using Docker. |
| It cannot find the files | Run `ls -lh` in the target environment. Pass the absolute path of the folder containing the two files. |
| The architecture, size or hash is wrong | Check `uname -m`, then rebuild for that architecture or copy both matching files again from the same output directory. |
| The version already exists with different content | Build with a new `VERSION` and upload that new pair of files. |
| SSH says `Permission denied (publickey)` | Verify the login user and key path. Ask the server administrator to confirm the matching public key was installed. |
| The installer fails during preflight or health checks | In Docker run `docker logs --tail 80 "$LAB_NODE"` and read `/var/lib/fortis/state/log/preflight.log` inside the container. On a VM use `doas tail -n 80 /var/lib/fortis/state/log/preflight.log`. |

## 7. Finish the test

For a disposable Docker lab, leave it running while reviewing the feature. To
delete it when done, first confirm the variables still refer to your lab.
Removing the test containers and volumes deletes the lab's database and DID.
The release files in `node/dist/` remain on your computer.

```sh
printf '%s\n' "$LAB_NODE" "$LAB_CA" "$LAB_VOLUME"
docker rm -fv "$LAB_NODE" "$LAB_CA" && docker volume rm "$LAB_VOLUME"
rm "$LAB_FILES/ca.pem"
rmdir "$LAB_FILES"
```

For a test VM you are keeping, use the ordinary signed update command with
the signed release folder you recorded, for example
`doas env FORTIS_NATIVE_WAIT_LOCK=1 fortis update /var/lib/fortis/state/app/releases/0.0.1`.
Substitute the actual folder you recorded on the test VM. Confirm the signed
version is serving, then remove the debug setting from `orchestrator.conf` (or
set it to `0`) with `doas vi /etc/fortis/orchestrator.conf`. If auto-update was
on when you began, run `doas fortis auto-update on`. Remove the two uploaded
files and the empty upload directories when you no longer need them. For a
test of signing itself, follow the [signed update workflow](releases.md#by-hand).
