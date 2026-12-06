# Operating a host

How to reach a host, where its logs are, and what it shows about itself.

## Reaching a host and reading its logs

A host made from the image (a DigitalOcean Droplet, or a virtual machine on
any other cloud) is reached over SSH, with the key chosen when it was
created. There is no password login and no root login: log in as `alpine` and
use `doas` for anything that needs the administrator.

```sh
# Replace ADDRESS with the host's public address, and the key path with yours.
ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes alpine@ADDRESS
```

`-i` names the key. `-o IdentitiesOnly=yes` makes SSH offer only that key;
without it, SSH may try every key it knows first and be refused for too many
attempts. To avoid typing both each time, add this to `~/.ssh/config` and
then use `ssh fortis-host`:

```
Host fortis-host
    HostName ADDRESS
    User alpine
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
```

The first connection asks to confirm the host's key; that is expected for a
new host. If the address was used by an earlier host, SSH refuses with a
"host key has changed" warning: remove the old entry with
`ssh-keygen -R ADDRESS` and connect again.

**What to read once you are in.**

| What | Command | Notes |
| --- | --- | --- |
| Which image this is | `cat /etc/fortis-image` | Image tag, source commit, build time, and bundled node version. The x86_64 disk also records `kernel_version`, `kernel_source_sha256` and `kernel_config_sha256`. |
| Which kernel is running | `uname -r` | On a VM, compare with `kernel_version` in `/etc/fortis-image`. The file also records the root PARTUUID and the source and config hashes. A container reports its host kernel. |
| The boot report (boot check image) | `cat /var/log/fortis-bootcheck.txt` | Written once, a minute or two after first boot |
| The system log | `doas tail -n 200 /var/log/messages` | Boot, network, SSH and first-boot messages |
| First-boot messages only | `doas grep tiny-cloud /var/log/messages` | Network setup, the SSH key, disk growth |
| Services and their state | `rc-status` | What is started, stopped or crashed |
| Follow the log as it grows | `doas tail -f /var/log/messages` | Ctrl-C to stop |

To fetch one thing without opening a session, put the command after the
address:

```sh
ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes alpine@ADDRESS cat /var/log/fortis-bootcheck.txt
```

**On a host made from the node host image**, the orchestrator's own log is
`/var/log/fortis-orchestrator.log`, and the rest are under its state folder
`/var/lib/fortis/state`, readable by the administrator only.

| What | Command |
| --- | --- |
| Health, as the orchestrator sees it | `doas fortis status` |
| First boot, certificates, installs and updates | `doas tail -n 200 /var/log/fortis-orchestrator.log` |
| The node's output | `doas tail -n 200 /var/lib/fortis/state/log/node.log` |
| The keeper: starts, stops, how the node ended | `doas tail -n 200 /var/lib/fortis/state/log/keeper.log` |
| The page server | `doas tail -n 200 /var/lib/fortis/state/log/page.log` |
| A candidate release under preflight | `doas tail -n 200 /var/lib/fortis/state/log/preflight.log` |
| The host's settings | `doas cat /etc/fortis/orchestrator.conf` |
| The firewall rules in force | `doas nft list ruleset` |

A new host needs a minute or two after it is created: the first page on
`http://ADDRESS/` says what it is waiting for, and `https://ADDRESS/` answers
once the certificate is issued and the node is installed.
[image/README.md](../image/README.md) describes the steps.

Each log is limited in size and keeps one older file beside it (`node.log.1`).
From outside, `http://ADDRESS/health.json` shows the health report without
logging in; the first page shows the node's checks and what the host is doing
about releases.

**If SSH does not answer.** Use the cloud's own console (on DigitalOcean:
the Droplet's page, Access, Recovery Console). The boot report is printed
there as well. No account has a password, so the console shows output but
cannot be used to log in; if a host cannot be reached at all, destroy it and
create another rather than try to repair it by hand.

## The first page and health

The supervisor checks node health every tick. It refreshes descriptive
dashboard data when the worker, release or relevant files change, with a
periodic refresh as a fallback. The live health timestamp, disk space and
download progress continue to update on the supervisor cadence.

The orchestrator is the only author of what this host shows about itself. It
writes five finished files, every few seconds and whenever something changes:

| File | Shown at | What it is |
| --- | --- | --- |
| `index.html` | `/` | The first page: the node's public identity (DID) with copy buttons; the services the node provides; the node's state, release and health checks with what the host is doing about newer releases (or, without automatic updates, an available or staged update with the command to use); and in the left column the machine, the node's state, the Node OS and node release, the host's name and address, and since when the node runs. The orchestrator's own checks are in `/health.json` and `fortis status` |
| `health.html` | `/health` | A page that sends the browser to the first page. It stays because `/health` is answered from it, with the report's status code, which monitoring may read |
| `health.json` | `/health.json` | The same report for monitoring tools, in a fixed, versioned form; `identity` holds the DID and machine ID ([fortis-did.md](fortis-did.md#136-the-did-on-the-hosts-pages)) |
| `node.json` | `/node.json` | The running release, update status, public identity, and services reported by the node |
| `health.status` | | One line, `STATUS WRITTEN_MS`, so whoever serves the report can answer with the right status code and notice a report that nobody refreshes |

- **Self-contained.** One file each, with nothing loaded from
  elsewhere. The wordmark, the background image and its floor light are
  inside the page. Its one script is a few lines that make the identity's
  copy buttons work; without it the buttons stay hidden and the values can
  still be selected.
  [assets/page-shell.html](../assets/page-shell.html) is the design; the
  build compiles it into the orchestrator.
- **Nothing private.** No paths, keys, setting values, device identifiers or
  provider answers. The DID and machine ID come from the key service's
  public identity report.
- **Health status.** `/health` and `/health.json` answer 200 for a fresh,
  healthy report and 503 for an unhealthy, missing, or stale report.
  See `kHealthFreshMs` in [pages.h](../orchestrator/pages.h) for the host
  page server's limit. `/node.json` returns 200 when the report exists.
  An available update or unreachable release store does not by itself
  make a host unhealthy.
- **Who serves them.** While no node runs (nothing installed yet, an update
  or a restart in progress, stopped), the page server does, on the public
  HTTP port, from its own container with no network. It serves exactly `/`,
  `/health`, `/health.json`, `/node.json` and certificate challenges, and
  answers anything else with a short notice.

While a current node release runs, it serves the host's reports over
HTTPS at `/`, `/health`, `/health.json`, and `/node.json`. Legacy
releases may omit `/node.json` while serving. The host page server
continues to serve that report while the node is stopped.

The landing page's left footer links to the public IP and optional DNS name
when those HTTPS endpoints are available. [Footer links and troubleshooting](RESERVED_IP.md#https-links-in-the-landing-page-footer)

## Serve a DNS name over HTTPS

Point the hostname's DNS record at the Node OS public address and leave
TCP port 80 reachable for ACME HTTP-01. Then run the host administrator
commands over SSH with `doas`, or run `fortis` in the container as its
administrator. [HTTP-01 requirements](https://letsencrypt.org/docs/challenge-types/#http-01-challenge)

```sh
doas fortis domain add node.example.org
doas fortis domain list
doas fortis domain remove node.example.org
```

Node OS accepts one configured DNS hostname alongside the IP address.
Use the hostname alone, without a URL scheme, port, or wildcard. To
switch hostnames, remove the current one before adding its replacement.
Node OS changes its own HTTPS configuration. Manage DNS records separately.

Changes persist through Node updates. If the node is running, changing
the hostname restarts it so it can load the new settings. A failed
certificate validation restores the previous settings. If the node is
stopped, the command saves the setting and the next start attempts
certificate issuance. Removing a hostname configured at first boot
disables it until an administrator adds a name again.

For unattended provisioning, specify the intended name explicitly in
[first-boot user data](../image/README.md#settings-at-creation-when-wanted)
with `FORTIS_HTTPS_DOMAIN=node.example.org`. Node OS then attempts ACME
validation automatically. A reverse DNS result or an incoming request's
Host header does not express the administrator's choice of hostname.

## Node service controls

The installed Node release defines its services and their defaults. To
disable a service, pass its ID to `fortis service off`. To enable it, use
`fortis service on`. For example:

```sh
doas fortis service off ai
doas fortis service on ai
```

For Docker, use your container's name in place of `fortis-node`:

```sh
docker exec fortis-node fortis service off ai
docker exec fortis-node fortis service on ai
```

The running node reports its IDs on the **Services** screen and in
`/node.json`. [Service IDs, settings, and routes](https://github.com/FortisNet/node/blob/main/docs/node-home.md#service-list)

To do this in the console, run `doas fortis` on a machine or
`docker exec -it fortis-node fortis` in Docker. Use **Left** and **Right**
to reach **Services**, **Up** and **Down** to select an item, and **Space**
to toggle it. On **Actions**, press **Enter** to run the selected command.
When it asks for a version or folder, enter a value or submit a blank line
to cancel. Actions such as update and restore ask for confirmation.

Node OS saves preferences by ID in its private operator settings and passes
them to Node at startup. Existing service variables in `/etc/fortis/node.env`
are translated at launch. An explicit ID preference overrides its legacy
setting. Releases that still read the original variables receive compatible
values. Node can ignore a preference for a service its release does not offer.

If a running service changes state, expect a short restart. Node OS checks the
reported state and restores the previous settings if the node rejects the change.
For a stopped node, use an ID supported by the installed release. It will read
the saved preference at startup. Preferences survive container replacement
when the same persistent host state is mounted.

The node serves its own list at `/node-services.json`. Node OS reads it
and publishes the same `services` list in `/node.json`, on the first page,
and in console screen **2**. When the report includes service IDs and
paths, the dashboard links to the node's page for each service, such as
`/ai`. Its API index, such as `/api/v1/ai`, shows whether the service is
enabled and which operations are registered. For disabled services, the
page and API index stay available and operations return 404. Core routes
such as `/healthz` stay available. The dashboard shows **Service report
unavailable** when the running node cannot supply the list.

## Firewall observations

Open `/firewall` for masked traffic statistics and the disk image's
kernel threshold observations. Use `fortis firewall` or console tab
**8** to inspect recent request metadata by IP as an administrator.
[Firewall guide](firewall.md)

## Sandbox for agent applications

A host with the sandbox installed runs agents' programs as isolated jobs
([sandbox.md](sandbox.md)). Open `/sandbox` from the node's landing page to
see the limits, what is reserved and how many jobs are in each state;
`/sandbox.json` is the same as data. Neither names a job. A host without
the sandbox says so on that page.

The node offers sandboxes to agents as one of its services. `fortis service
off sandbox` and `fortis service on sandbox` switch that service; the host's
sandbox itself keeps running. The node's settings for it are set like any
other: `fortis env set FORTIS_SANDBOX_GRANT_TOKEN` reads from standard input
the token with which a sandbox may be created (without one nobody can
create a sandbox), and `fortis env unset FORTIS_SANDBOX_GRANT_TOKEN` removes
it. While a node serves, `/sandbox` is its page for the service, with a
chart of the service's traffic over the last 72 hours, and the host's report
stays at `/sandbox.json`.

`fortis sandbox` prints the limits, the reservations and every kept job.
`fortis sandbox jobs`, `job ID`, `output ID`, `stop ID`, `remove ID`,
`doctor` and `recover` inspect and manage jobs; they need root.

## WireGuard Protocol

Open `/wireguard` from the node's landing page to see the host's aggregate
tunnel statistics. Press **9** in the `fortis` console for administrator
controls and per-peer details. Use `fortis service on wireguard` or
`fortis service off wireguard` to change the host preference. With
`NODE_MANAGED` enabled, the node application manages authenticated peer
leases within the limits set by Node OS.
[WireGuard setup, lifecycle, troubleshooting and Docker tests](wireguard.md)

## Local performance benchmark

On Linux with Python and OpenSSL installed, build the Node OS controller
and the native node from their respective checkouts, then run this from
the Node OS checkout. Use sibling checkouts or pass `--node-tests` with
the path to the node's test directory.

```sh
python3 tests/node_os_benchmark.py build/native-controller ../node/build/fortis_node
```

The fixture uses a locally generated certificate and signing key, the real
keeper and node process, and a test shim for the container runtime. It
measures authenticated network-catalog reads over reused and new HTTPS
connections, read interruptions during signed updates, and controller
time and memory when verifying an already selected release. It reports
JSON and deletes its temporary data. Run each controller sequentially on the
same Linux machine for a comparison. The fixture uses local synthetic
data and omits production preflight and observation timers.

## Node environment settings

Use `fortis env` as the host administrator to manage settings that the
node reads at startup. For example, on a Node OS machine:

```sh
doas fortis env set COINGECKO_TIER
doas fortis env set COINGECKO_API_KEY
doas fortis env list
doas fortis env get COINGECKO_TIER
```

Enter `demo` or `pro` at the tier prompt, then enter the key at the key
prompt. In Docker, replace `doas` with `docker exec -it fortis-node`,
using your container's name. For automation, pass one value on standard
input. Use `docker exec -i` with a pipe. The value is hidden in terminal
input and is excluded from command-line arguments. `env list` shows
names only. `env get NAME` prints the value to the terminal or pipe, so
use it carefully with credentials.

To do the same in the interactive `fortis` console, go to **Actions** and
choose **List node environment names**, **Read one node environment
value**, **Set one node environment value**, or **Remove one node
environment override**. The prompts for reading, setting and removing
an override accept a variable name. The set action then asks for its
value with echo disabled.

Names use uppercase letters, digits and underscores, beginning with a
letter. Values are single printable lines. Find the current size limits
and reserved names in `OperatorEnvName` and `OperatorEnvValue` in
[the controller](../orchestrator/native_update.cpp). Node OS owns
listener, identity and storage wiring. Use `fortis service` for the
service switches. The node release defines which other variables it
supports and validates them at startup. Check the
[node configuration reference](https://github.com/FortisNet/node#configuration)
for provider-specific options. Use either a CoinGecko key file or
`COINGECKO_API_KEY` according to that release's configuration rules.

The administrator-only override file is `operator-node.env` in the
host state directory, `/var/lib/fortis/state` in the images. Overrides
take precedence over `/etc/fortis/node.env`. Use `fortis env unset NAME`
to drop an override and fall back to the base setting or the node's
default. A signed node update reuses the same overrides. A Docker
restart or replacement also retains them when it uses the same
persistent host state volume.

The keeper injects the effective environment when it launches the node.
The node reads it once at startup and keeps the configuration in memory
for the life of the process. It does not poll for changes.

- When the node is running, `fortis env set` and `fortis env unset` apply
  changes through a short restart of the node process. Node OS checks
  readiness and restores the previous settings if startup fails. If the
  restart is interrupted, the supervisor or `fortis recover` can restore
  the previous settings.
- When the node is stopped, the command saves the change for the next
  start, when the node validates it.
- Repeating the same override skips the restart. If you edit a referenced
  file in place, such as an Ethereum RPC profile or checkpoint, run
  `fortis stop` followed by `fortis start` to load the edited file.

The database backup excludes these environment overrides. Keep a separate
protected copy of the host configuration and provision credentials
before restoring onto a fresh host.

## Updates of the node

A host with a release store installs newer node releases by itself; a host
without one (the default) runs what its image brought until an operator
installs something else. [releases.md](releases.md) has the whole story.

| To do this | Command |
| --- | --- |
| See what the host is doing about releases | Open `/`, or `/node.json` |
| See what the store offers | `doas fortis releases` |
| Install one release by hand | `doas fortis fetch VERSION`, then `doas fortis update VERSION` |
| Select a signed main-branch build by commit | `doas fortis update-commit SHA`, or console **7 → U** and `commit:SHA` |
| Turn off automatic installation | `doas fortis auto-update off` |
| Control the HTTPS maintenance cache | `doas fortis cache status\|on\|off` |
| Follow the other channel | Set `FORTIS_NATIVE_CHANNEL=edge` (or `stable`). Having these two channels is provisional and expected to change |

The controller reads these settings again on subsequent checks. An install
takes the update lock. Commands that need that lock may wait or report
that another update is active.

An accepted release that repeatedly crashes can still be rolled back.
The previous signed executable reopens the live database, and Node OS
skips the failed release on subsequent automatic checks.
[Automatic rollback and the Docker test](automatic-rollback.md)

The maintenance cache defaults to ON for three seconds. The Node OS homepage
and `fortis cache status` show the current setting. During an update or
rollback a temporary HTTPS responder can serve a fresh copy of
`GET /node-features.json`. Check `fortis cache stats` for the active
responder's budget and counters. The next launch can get fewer slots
than the saved `fortis cache connections` setting when memory is tight.
[Cache flows, memory and connection limits, diagnostics, and Docker test](maintenance-cache.md)
