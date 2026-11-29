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
| Which image this is | `cat /etc/fortis-image` | Docker build tag, source commit, modification flag, build time, and bundled node version |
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

## Node service controls

All eight services default to on in the current node executable. To
disable one, pass its ID to `fortis service off`. To restore it, use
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

`fortis help` lists the IDs `prices`, `news`, `ai`, `networks`, `wallet`,
`cross-chain`, `stocks`,
and `dash-payments`. [Service IDs, settings, and routes](https://github.com/FortisNet/node/blob/main/docs/node-home.md#service-list)

To do this in the console, run `doas fortis` on a machine or
`docker exec -it fortis-node fortis` in Docker. Use **Left** and **Right**
to reach **Services**, **Up** and **Down** to select an item, and **Space**
to toggle it. On **Actions**, press **Enter** to run the selected command.
When it asks for a version or folder, enter a value or submit a blank line
to cancel. Actions such as update and restore ask for confirmation.

The command saves the setting in `/etc/fortis/node.env`. If the service
state changes on a running node, expect a short interruption while the
node restarts. A stopped node applies the setting on its next start.
Settings survive `docker restart` of the same container. When creating a
replacement container, pass your chosen service settings at first boot.

The node serves its own list at `/node-services.json`. Node OS reads it
and publishes the same `services` list in `/node.json`, on the first page,
and in console screen **2**. When the report includes service IDs and
paths, the dashboard links to the node's page for each service, such as
`/ai`. Its API index, such as `/api/v1/ai`, shows whether the service is
enabled and which operations are registered. For disabled services, the
page and API index stay available and operations return 404. Core routes
such as `/healthz` stay available. The dashboard shows **Service report
unavailable** when the running node cannot supply the list.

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
| Keep a host on the release it has | Set `FORTIS_NATIVE_AUTO_UPDATE=0` in `/etc/fortis/orchestrator.conf` |
| Follow the other channel | Set `FORTIS_NATIVE_CHANNEL=edge` (or `stable`). Having these two channels is provisional and expected to change |

Settings are read again at every step, so a change needs no restart. While
the host downloads or installs a release, other `fortis` commands answer
"another update is active": wait for it to finish.

Not built yet: HTTPS on the page server. Until then, a visitor arriving over
`https://` while no node runs gets no answer; `http://` works.
