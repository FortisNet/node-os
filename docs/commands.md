# Operating a host commands

## Operating a host

Use the provisioned SSH account as `VM_USER` in the login example below.
[SSH account and access instructions](operating.md#reaching-a-host-and-reading-its-logs)

| To do this | On a machine | In a container |
| --- | --- | --- |
| Log in | `ssh VM_USER@ADDRESS`, key only | `docker exec -it fortis-node sh` |
| See health | `doas fortis status`, or open `/health.json` | `docker exec fortis-node fortis status` |
| Read the log | `doas tail -f /var/log/fortis-orchestrator.log` | `docker logs -f fortis-node` |
| See which release runs and what the host is doing about newer ones | Open `/`, or `/node.json` | The same |
| List releases on offer | `doas fortis releases` | `docker exec fortis-node fortis releases` |
| Download and verify one by hand | `doas fortis fetch VERSION` | `docker exec fortis-node fortis fetch VERSION` |
| Install it by hand | `doas fortis update VERSION` | `docker exec fortis-node fortis update VERSION` |
| Install a signed main-branch build by commit | `doas fortis update-commit SHA` | `docker exec fortis-node fortis update-commit SHA` |
| Switch a node service off | `doas fortis service off ai` | `docker exec fortis-node fortis service off ai` |
| Control automatic signed updates | `doas fortis auto-update status\|on\|off` | `docker exec fortis-node fortis auto-update status\|on\|off` |
| Control the HTTPS maintenance cache | `doas fortis cache status\|on\|off` | `docker exec fortis-node fortis cache status\|on\|off` |
| Back up the running database | `doas fortis data_backup` | `docker exec fortis-node fortis data_backup` |
| Stop the node for a full database backup | `doas fortis node_backup` | `docker exec fortis-node fortis node_backup` |
| See everything at once, with the commands a key away | `doas fortis` | `docker exec -it fortis-node fortis` |

## The console: `fortis`

`fortis` with no arguments opens the interactive console. Use **Left**
and **Right** to change tabs. Use **Up** and **Down** to select items or
scroll a report. On **Services**, press **Space** to toggle the selected
service. On **Actions**, press **Enter** to run the selected command or
open its input prompt. Press **Q** to quit.

On a DigitalOcean VM, **Overview** and `doas fortis console snapshot`
show **DO PROFILE** automatically. The console reads DigitalOcean's
vendor metadata once per session and looks for `system_info.distro`.
It never runs the supplied scripts or stores the response.
**Unknown** means the profile is missing or unrecognized. **Unavailable**
means the metadata request returned no usable response.
Several [tested import choices](direct-image-build.md#digitalocean-distribution-selection-1-january-2027)
share a profile. Check the DigitalOcean dashboard for the exact import
label. The profile stays local and has no effect on boot or SSH settings.

```text
+----------------------------------------------------------------------------------------+
| FORTISNET NODE  The node is running                                                    |
|  1 Overview  [2 Services]  3 Releases   4 Health   5 Identity   6 Log   7 Actions   8 Firewall      |
+----------------------------------------------------------------------------------------+
| [on ] Price discovery        Prices, history, candles and token discovery              |
| [on ] News & media           Publisher feeds, articles and reactions                   |
| > [off] AI models            Not enabled                                               |
| [on ] Network catalog        Supported networks and their capabilities                 |
| ...                                                                                    |
| < > tabs  ^ v pick  Space toggle                                                       |
+----------------------------------------------------------------------------------------+
```

| Key | Screen |
| --- | --- |
| `1` | **Overview**: the node's state, health, Node OS, release, name, address, running time, the machine, the DID, services and releases in one page |
| `2` | **Services**: the node's reported service settings. Press **Space** on a service to change its setting |
| `3` | **Releases**: the running release and its checks, automatic updates, what is waiting or available, skipped releases and the install history |
| `4` | **Health**: every check of the host and of the node, as in `/health.json` |
| `5` | **Identity**: the DID and machine ID, and the key service ([Fortis DID](../README.md#fortis-did)) |
| `6` | **Log**: the end of the orchestrator's log |
| `7` | **Actions**: select an operator command and press **Enter**, or use the letter beside it. Update accepts a version, `commit:SHA` with the full 40-character SHA, or an absolute signed release folder. Install, stop, restore and recovery actions ask for confirmation |
| `8` | **Firewall**: inspect recent requests by source IP |
| `9` (also `0`) | **IPs**: show configured HTTPS addresses. Press **Enter** to run an IP command as an administrator |
| `q` | Quit |

It refreshes every two seconds, works without colour (`NO_COLOR`, or a plain
terminal), and only reads the reports the orchestrator publishes, so it never
holds up the host: a command it runs waits for the orchestrator's current
round, then goes ahead. In a container, give `docker exec` the `-it`
options, as above. Without a terminal, `fortis console snapshot` prints every
screen once, as plain text.

## Every command

On a VM, run `doas fortis COMMAND` after logging in. For a container, run
`docker exec fortis-node fortis COMMAND`. `fortis help` prints this list.

| Command | What it does |
| --- | --- |
| `fortis` | The console, above |
| `fortis status` | The full health report and the running release, as JSON |
| `fortis firewall [IP [BEFORE]]` | Show administrator-only source statistics and request history. The public page at `/firewall` uses rotating source hashes. [Firewall guide](firewall.md) |
| `fortis sandbox [status\|jobs\|job ID\|output ID\|stop ID\|remove ID\|doctor\|recover]` | Inspect and manage the sandbox that runs agent applications. The public page at `/sandbox` shows limits and totals without naming a job. [Sandbox](sandbox.md) |
| `fortis vpn status\|drain\|resume\|slots set N` | Show or change how many customers the VPN gateway admits. [VPN capacity](fortiswire-managed-gateway.md#stage-29--change-capacity-without-restarting) |
| `fortis vpn accelerator [status\|on\|off]` | Show or change the VPN's TCP accelerator with BBR, on by default. [TCP accelerator](fortiswire-managed-gateway.md#tcp-accelerator) |
| `fortis releases` | The releases the store offers, and which this host can run |
| `fortis fetch VERSION` | Download and verify a release, without installing it |
| `fortis update VERSION` | Install a downloaded release; `fortis update FOLDER` installs a release folder |
| `fortis update --unsigned /absolute/FOLDER` | Install a local debug build with explicit host opt-in. [Setup](releases.md#install-an-unsigned-local-debug-build) |
| `fortis update-commit SHA [FOLDER]` | Install a signed build for a full source commit. In the console, enter `commit:SHA` when updating |
| `fortis auto-update status\|on\|off` | Read or change automatic signed updates |
| `fortis cache status\|on\|off` | Show or change the HTTPS maintenance cache. The Node OS homepage and CLI show the default of ON for three seconds, with a 100 MB ceiling and one 64 KiB slot. [Maintenance cache](maintenance-cache.md) |
| `fortis cache stats` | Read maintenance cache activity and current payload bytes |
| `fortis cache purge` | Clear the current cached response |
| `fortis cache connections [COUNT]` | View or set the maximum for the next maintenance responder |
| `fortis service on\|off ID` | Save a service setting and restart the running node when the setting changes |
| `fortis prices list` | List the coins selected for scheduled USD price warming |
| `fortis prices add COIN-ID` | Add a CoinGecko ID to the persistent warm list |
| `fortis prices remove COIN-ID` | Remove a coin from the persistent warm list |
| `fortis env list` | Show manageable node environment names |
| `fortis env get NAME` | Print one effective value |
| `fortis env set NAME` | Read a value from stdin, persist it, and restart a running node |
| `fortis env unset NAME` | Remove an override and apply the first-boot value if one exists |
| `fortis retry FOLDER` | Install a release folder that was refused before |
| `fortis data_backup` | Checkpoint the database while the node is serving ([backup guide](backup.md)) |
| `fortis backup-dir` | Print the configured backup directory for scheduled backups |
| `fortis node_backup` | Stop the node for a full database-directory backup and restart it |
| `fortis restore FOLDER` | Put a backup back, checking it first; the database it replaces is kept |
| `fortis stop` | Stop the node; it stays stopped until it is started |
| `fortis start` | Start the node |
| `fortis recover` | Finish or undo an update that was interrupted |
| `fortis adopt` | Take over a node that runs but is not recorded |
| `fortis domain list` | Print the configured HTTPS hostname, if any |
| `fortis domain add HOSTNAME` | Set the HTTPS hostname and obtain a certificate when Node starts |
| `fortis domain remove HOSTNAME` | Remove the HTTPS hostname so Node serves by IP address |
| `fortis ip list` | Show the primary and additional HTTPS IPv4 addresses |
| `fortis ip add ADDRESS` | Keep the primary address and configure an additional public IPv4 for HTTPS |
| `fortis ip remove ADDRESS` | Remove the additional address |
| `fortis certificates` | Renew the HTTPS certificate if it is due |
| `fortis console snapshot` | Every console screen once, as plain text |
| `fortis help` | The list of commands |

Price warm list changes restart a running node and persist through node
updates. They require a node release that supports `FORTIS_PRICE_WARM_COINS`.
Without an override, `fortis prices list` shows the built-in list, which the
node warms when the price snapshot is enabled. An empty saved list turns
off scheduled coin warming. Removed coins can still be fetched on demand.

The installed node release defines which services are available and their
defaults. To turn AI on, use `fortis service on ai`. Find service IDs in
the console's **Services** screen or `/node.json`. Node OS reads this
information from the node's `/node-services.json` and links to the service
pages from the dashboard. [Service controls](operating.md#node-service-controls)

Set provider configuration with `fortis env set NAME`. For example,
`docker exec -it fortis-node fortis env set COINGECKO_API_KEY` prompts for
the value without echoing it. The same commands are in **Actions** in
the interactive console. Node OS stores the overrides in private host
state and supplies them to each release at startup. See
[node environment settings](operating.md#node-environment-settings).

Commit updates require a signed build for the selected SHA. The release
store provides indexed builds, and
`fortis update-commit SHA /absolute/path/to/release` accepts a local signed
bundle. [Commit release instructions](releases.md#install-a-build-by-git-commit)

Also on a machine:

| Command | What it shows or does |
| --- | --- |
| `cat /etc/fortis-image` | Which image this is: commit, orchestrator, node release, release key |
| `doas tail -f /var/log/fortis-orchestrator.log` | The orchestrator's log |
| `doas tail -n 200 /var/lib/fortis/state/log/node.log` | The node's log ([docs/operating.md](operating.md)) |
| `doas tail -f /var/log/messages` | The system log, first boot included |
| `/etc/fortis/orchestrator.conf` | The host's settings, edited with `doas` ([docs/releases.md](releases.md) lists the update settings) |

`/health.json` gives monitoring tools the host's health report: every check
of the orchestrator and the node. It answers 200 only when everything is
healthy. `/health` answers with the same status code, and sends a browser to
the first page.

On first start, Node OS checks the FortisNet signed `stable` channel
and installs the newest compatible release it offers. If the channel
index is absent, the landing page says so and the host uses the signed
release bundled in its image when available. The first page and
`/node.json` report later checks and updates.
[docs/releases.md](releases.md) explains all of it.
## Regional VPN gateways

See [global VPN gateway enrollment](global-vpn-gateway.md) before using `doas fortis vpn enable` on a fresh regional machine.
