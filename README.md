[![FortisNet](assets/fortisnet-lockup-black.svg)](https://fortisnet.io)

> *People and AI agents will work across borders, services and networks.
> They need a shared foundation for identity, resources, value and
> verifiable results. FortisNet is building toward that foundation.*

# FortisNet Node OS

FortisNet Node OS is a Linux-based operating system for FortisNet nodes.
Its orchestrator installs, updates and recovers the node. Node OS is
available as an x86-64 virtual machine disk and as container images for
x86-64 and ARM64.

On first boot, the image configures the host, obtains a certificate
when the configured authority can reach it, and verifies and starts the
bundled node. The status page shows progress. The
[first-boot guide](docs/first-boot.md) covers public deployment and local testing.

[![Build](https://github.com/FortisNet/node-os/actions/workflows/build.yml/badge.svg)](https://github.com/FortisNet/node-os/actions/workflows/build.yml)
[![CodeQL](https://github.com/FortisNet/node-os/actions/workflows/codeql.yml/badge.svg)](https://github.com/FortisNet/node-os/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/FortisNet/node-os/badge)](https://scorecard.dev/viewer/?uri=github.com/FortisNet/node-os)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

![The health page of a running node: every check is healthy](docs/health-page.jpg)

> **Status: development.** The current focus is a host that an operator
> can install, update, and recover while serving FortisWallet. See
> [release and deployment status](#release-and-deployment-status).

## What you get

One build produces three images from the same sources. Each is named after
the commit it was built from.

| Image | Use it for |
| --- | --- |
| **Disk image**, x86-64 (`.qcow2`) | A new virtual machine on a cloud. The main way to run a node: the machine is dedicated to it |
| **Container image**, x86-64 | A server that already runs Docker, with an Intel or AMD processor |
| **Container image**, ARM64 | A server that already runs Docker, with an ARM processor |

The node itself, the program wallets and applications talk to, is developed
in [FortisNet/node](https://github.com/FortisNet/node). This repository is
everything around it.

The x86-64 disk boots Linux 6.18.66, built from pinned upstream source.
Limine starts the kernel under BIOS or UEFI. Built-in drivers let Linux
mount the ext4 root partition by its GPT `PARTUUID` without an initramfs
or loadable kernel modules. The container images use the host's kernel.
[Kernel build and boot checks](docs/kernel.md)

Each image includes the **orchestrator**, one signed **node release**,
and the public key used to verify later node releases. On a VM, the
firewall opens ports 22, 80 and 443 by default. The optional WireGuard
pilot opens one configured UDP port.
[Image contents](image/README.md) · [What runs in Node OS](OPERATING_SYSTEM.md) ·
[WireGuard guide](docs/wireguard.md)

## Quick start

Images are built by this repository's pipeline and published on the
[releases page](https://github.com/FortisNet/node-os/releases): numbered
releases, and **edge**, rebuilt from every commit on `main`. The container
images are also at `ghcr.io/fortisnet/node-os`.
[docs/releasing.md](docs/releasing.md) shows how to check a download. You
can also [build them yourself](#building).

### On a cloud, from the disk image

1. Upload `fortis-node-os-x86_64-COMMIT.qcow2` as a custom image to a
   provider that supports its first-boot provisioning.
2. Create a virtual machine from it, with your SSH key.
3. Open `http://ADDRESS/` to see first-boot progress. When the certificate
   and node are ready, open `https://ADDRESS/`.

For DigitalOcean, use the Docker instructions below. Before treating the
custom disk image as supported there, verify the exact release on a test
Droplet. [Cloud boot check](docs/first-boot.md#checking-a-disk-image-on-a-test-vm)

### On a server with Docker

```sh
docker run -d --name fortis-node --restart unless-stopped \
  --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE \
  --security-opt apparmor=unconfined --cgroupns private \
  --init --stop-timeout 240 \
  -p 80:80 -p 443:443 \
  -v fortis-data:/var/lib/fortis \
  ghcr.io/fortisnet/node-os:latest
docker logs -f fortis-node
```

Docker picks the image for the server's processor, Intel/AMD or ARM.

The server must be reachable from the internet on ports 80 and 443. Each
option is explained in [image/README.md](image/README.md#the-container-packaging).

### Where it has been tried

| Where | Image | How |
| --- | --- | --- |
| GitHub's x86-64 and ARM64 runners | Both container images | Automatically, on every build: first start to a node answering over HTTPS |
| A DigitalOcean Droplet with Docker | Container, x86-64 | By hand, with a certificate from Let's Encrypt's staging service |
| Docker Desktop on an Apple silicon Mac | Container, ARM64 | By hand |
| QEMU | x86-64 disk image | CI checks BIOS and UEFI with VirtIO block, VirtIO SCSI, and NVMe. Each guest completes NoCloud setup and serves a healthy node |

The disk image has not yet been started on a real cloud. If you try it on
one, please [tell us](https://github.com/FortisNet/node-os/issues) how it
went.

## What happens on first start

```mermaid
flowchart LR
    A["Machine or container starts"] --> B["Host configures itself"]
    B --> C["Status page on port 80"]
    C --> D["Certificate from Let's Encrypt"]
    D --> E["Signed node release is verified and installed"]
    E --> F["Node serves HTTPS on port 443"]
    F --> G["Orchestrator keeps watch: health, renewals, updates, recovery"]
```

Each step is retried until it succeeds, and the status page says in one
sentence what the host is waiting for.
[docs/first-boot.md](docs/first-boot.md) follows every step to the file that
does it.

## How it is kept safe

- **Signed releases.** The host verifies release signatures using its
  configured trust keys before running a release. A downloaded artifact
  gets the same verification as a local artifact.
- **Update recovery.** Node OS trials a verified release, backs up the
  database before activation, and observes the candidate. A crash loop
  shortly after acceptance also triggers automatic rollback. The previous
  verified executable opens the current database, so writes the candidate
  already confirmed are still there. The host skips the failed release at
  future automatic update checks. [Automatic rollback and Docker test](docs/automatic-rollback.md)
- **Docker host boundary.** The outer container uses elevated Linux
  capabilities and an AppArmor override for the nested runtime. Review
  the exact flags and their purpose in the
  [container packaging guide](image/README.md#the-container-packaging).
  A dedicated VM gives the node host its own kernel boundary.
- **The node has no privileges.** It runs in its own container as an
  ordinary user, with no capabilities, a read-only filesystem, memory and
  process limits and a system call filter. The orchestrator owns the public
  ports and hands them over already open.
- **Separate network helpers.** Certificate requests and downloads run
  under separate users. The orchestrator verifies the results before
  applying them.
- **Small enough to read.** The orchestrator runs the container runtime
  `crun` and the local identity service `fortis-keyd`. Updates run without
  a shell, `curl` or a package manager. There is no container daemon or remote
  management agent.
- **Hardened builds.** Static, position-independent programs; every source
  file's compiler flags are audited before a release is accepted.
- **Checked before publication.** The release workflow runs the build,
  analysis, sanitizer and fuzz gates, and tests the container images over
  HTTPS. The [workflow](.github/workflows/build.yml) and
  [verification guide](docs/development.md) list the current checks.
- **You can check what you download.** Checksums, signed build provenance, a
  cosign signature and a list of the software inside come with every image,
  and the images are scanned for known vulnerabilities every week.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Fortis DID

Node OS starts and supervises `fortis-keyd`. The key service creates the
host's `did:fortis:pq2:…` identity on first boot and persists it in the key
state directory. Restarting with the same volume preserves the DID. The
host reports it on the dashboard, in `/health.json`, and in `/node.json`
once the key service has published the public identity.

The key service owns the secret keys and implements a local signing
protocol and log. The current node serves the dashboard that displays the host's identity. Passing
a signing connection through `FORTIS_KEYS_FD`, binding the DID to a
network endpoint, and exporting an encrypted identity for recovery are
planned.

See the [identity implementation status](docs/fortis-did.md#19-status)
for what ships and what is planned. The
[signing client design](docs/fortis-did.md#12-using-it-from-the-node-in-c)
covers the API. [Key policy](keys/key_policy.h) holds the lifetime and
renewal constants for the planned runtime certificates.

## Built in public

The image pipeline builds Node OS from this repository and publishes
verifiable provenance. The image includes a prebuilt, separately signed
node release selected by [image/node-release.conf](image/node-release.conf).
The signature and pinned digest identify the node that went into the
image. See [release provenance](docs/releasing.md).

### Three ideas you need

| Idea | In one sentence |
| --- | --- |
| **Hash** | A short fingerprint of a file (here SHA-256). Change one byte of the file and the fingerprint is completely different, so two files with the same hash are the same file |
| **Signature** | A proof made with a *private* key that anyone can check with the matching *public* key. Only the holder of the private key can make it; checking needs no secret |
| **Provenance** | A signed statement by GitHub itself: "this file, with this hash, was built by this workflow, from this commit of this repository" |

### From a change to a download

```mermaid
flowchart TD
    A["1. A change is proposed<br/>as a pull request"] --> B["2. The gate<br/>two compilers, every test,<br/>sanitizers, fuzzing, four analysers"]
    B --> C["3. The orchestrator is compiled<br/>on GitHub, once for each<br/>processor family"]
    N["The signed node release<br/>pinned by its hash"] --> D
    C --> D["4. Assemble the disk and two containers"]
    K["Linux built from pinned source"] --> D
    D --> E["5. Test both containers over HTTPS<br/>and boot the disk in six QEMU configurations"]
    E --> F["6. After the merge: published<br/>with checksums, provenance,<br/>signatures and a software list"]
```

1. **A change is proposed.** A change reaches `main` as a pull request
   that everyone can read.
2. **The gate runs** ([docs/development.md](docs/development.md)). The code
   is built with two different compilers and every test must pass with
   both, then again with tools that catch memory errors while the tests
   run. The parsers are fed hundreds of thousands of random inputs. Four analysers read
   the code. One failure stops everything.
3. **The orchestrator is compiled** on GitHub's own machines, separately on
   an Intel/AMD machine and on an ARM machine. The build checks that every
   source file was compiled with the hardening options.
4. **The images are assembled.** CI builds the pinned Linux kernel twice,
   compares the outputs, and installs the kernel in the x86-64 disk.
   Assembly installs the current userspace packages from the distribution
   repositories and records their exact versions in the SBOM. It verifies
   the signature on the bundled node release.
   [Kernel build](docs/kernel.md) · [Node release pin](image/node-release.conf)
5. **The images are tested.** Each container image must serve the node over
   HTTPS on its target architecture. Six QEMU checks boot the x86-64 disk
   through Limine and verify the root partition, first-boot setup, and node health.
6. **Only then is anything published,** and only from `main`. A pull
   request cannot publish.

### How the node release is signed

A host runs a node release only when it is signed with the release key. The
public half of that key is in this repository
([image/release-public.pem](image/release-public.pem)) and inside every
image. The private half is stored by GitHub as a secret that no person and
no ordinary workflow can read.

```mermaid
flowchart LR
    U["A node release is uploaded<br/>as a draft"] --> K["GitHub checks it<br/>hashes, processor, size"]
    K --> P{"A maintainer reads<br/>what will be signed<br/>and approves"}
    P --> S["GitHub signs it<br/>with the release key"]
    S --> R["Node OS maintainers pin<br/>its hash in a pull request"]
```

FortisNet/node hosts the protected signing workflows. Each signing
requires a reviewer. The protected jobs sign the exact manifest or
index bytes checked by an earlier job.
[Node signing workflow](https://github.com/FortisNet/node/actions/workflows/sign-node-release.yml)

### Check it yourself

| What you want to know | How to check |
| --- | --- |
| The download arrived intact | `sha256sum -c SHA256SUMS --ignore-missing` |
| It was built by this repository's workflow, from a commit you can read | `gh attestation verify FILE --repo FortisNet/node-os` |
| The same, without GitHub's tools | `cosign verify-blob` and `cosign verify` ([docs/releasing.md](docs/releasing.md#checking-a-download)) |
| What software is inside | The `.spdx.json` file beside each image |
| Which commit, orchestrator and node a running host has | `cat /etc/fortis-image` on the host |

### What is not built in public yet

The node program itself. Its source is public, in
[FortisNet/node](https://github.com/FortisNet/node), but today a maintainer
compiles it and uploads it; GitHub then checks it against its description
and signs it after approval, as above. So you can read the source, verify
*which* node release an image contains and that the release key signed it,
but not yet prove *how it was compiled*. Building it on GitHub, the same
way as everything here, is the next step.

## Operating a host

Use the provisioned SSH account as `VM_USER` in the login example below.
[SSH account and access instructions](docs/operating.md#reaching-a-host-and-reading-its-logs)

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

### How HTTPS requests and caching work

Node OS holds the public listening socket. The running node accepts HTTPS
from that socket, applies its API access rules, and can reuse internal
data such as stored price quotes. During an update or rollback, Node OS can
briefly answer an anonymous `GET /node-features.json` itself. The host
requires a matching HTTPS host and port, the exact path, and a fresh public
response. Authenticated requests, writes, and requests asking to bypass
caching need the live node.

The host cache defaults to ON for up to three seconds. It uses one 64 KiB
response slot under a 100 MB ceiling. A fresh response replaces the
previous one, and a timer removes expired entries even when there is no
client traffic. The node uses separate limits for its own service data.
The homepage shows cache requests, current memory use, and the configured
maintenance HTTPS maximum beside the disk tag. The maximum defaults to
10,240. Use `fortis cache connections [COUNT]` to view or change it and
`fortis cache stats` or `fortis cache purge` to inspect or clear the cache.
The homepage and `fortis cache status` show the effective connection
count and memory budget. At launch the maintenance responder gets
at most half of available memory, including cgroup headroom.
[Maintenance cache flows, eligibility, diagnostics, and Docker test](docs/maintenance-cache.md)

### The console: `fortis`

`fortis` with no arguments opens the interactive console. Use **Left**
and **Right** to change tabs. Use **Up** and **Down** to select items or
scroll a report. On **Services**, press **Space** to toggle the selected
service. On **Actions**, press **Enter** to run the selected command or
open its input prompt. Press **Q** to quit.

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
| `5` | **Identity**: the DID and machine ID, and the key service ([Fortis DID](#fortis-did)) |
| `6` | **Log**: the end of the orchestrator's log |
| `7` | **Actions**: select an operator command and press **Enter**, or use the letter beside it. Update accepts a version, `commit:SHA` with the full 40-character SHA, or an absolute signed release folder. Install, stop, restore and recovery actions ask for confirmation |
| `8` | **Firewall**: inspect recent requests by source IP |
| `q` | Quit |

It refreshes every two seconds, works without colour (`NO_COLOR`, or a plain
terminal), and only reads the reports the orchestrator publishes, so it never
holds up the host: a command it runs waits for the orchestrator's current
round, then goes ahead. In a container, give `docker exec` the `-it`
options, as above. Without a terminal, `fortis console snapshot` prints every
screen once, as plain text.

### Every command

On a VM, run `doas fortis COMMAND` after logging in. For a container, run
`docker exec fortis-node fortis COMMAND`. `fortis help` prints this list.

| Command | What it does |
| --- | --- |
| `fortis` | The console, above |
| `fortis status` | The full health report and the running release, as JSON |
| `fortis firewall [IP [BEFORE]]` | Show administrator-only source statistics and request history. The public page at `/firewall` uses rotating source hashes. [Firewall guide](docs/firewall.md) |
| `fortis wireguard on\|off\|status\|counters\|peers` | Manage the optional WireGuard service, inspect its peers and view its traffic history. The interactive console has a WireGuard tab. [WireGuard commands and dashboard](docs/wireguard.md#administrator-commands) |
| `fortis sandbox [status\|jobs\|job ID\|output ID\|stop ID\|remove ID\|doctor\|recover]` | Inspect and manage the sandbox that runs agent applications. The public page at `/sandbox` shows limits and totals without naming a job. [Sandbox](docs/sandbox.md) |
| `fortis releases` | The releases the store offers, and which this host can run |
| `fortis fetch VERSION` | Download and verify a release, without installing it |
| `fortis update VERSION` | Install a downloaded release; `fortis update FOLDER` installs a release folder |
| `fortis update --unsigned /absolute/FOLDER` | Install a local debug build with explicit host opt-in. [Setup](docs/releases.md#install-an-unsigned-local-debug-build) |
| `fortis update-commit SHA [FOLDER]` | Install a signed build for a full source commit. In the console, enter `commit:SHA` when updating |
| `fortis auto-update status\|on\|off` | Read or change automatic signed updates |
| `fortis cache status\|on\|off` | Show or change the HTTPS maintenance cache. The Node OS homepage and CLI show the default of ON for three seconds, with a 100 MB ceiling and one 64 KiB slot. [Maintenance cache](docs/maintenance-cache.md) |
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
| `fortis data_backup` | Checkpoint the database while the node is serving ([backup guide](docs/backup.md)) |
| `fortis node_backup` | Stop the node for a full database-directory backup and restart it |
| `fortis restore FOLDER` | Put a backup back, checking it first; the database it replaces is kept |
| `fortis stop` | Stop the node; it stays stopped until it is started |
| `fortis start` | Start the node |
| `fortis recover` | Finish or undo an update that was interrupted |
| `fortis adopt` | Take over a node that runs but is not recorded |
| `fortis certificates` | Renew the HTTPS certificate if it is due |
| `fortis console snapshot` | Every console screen once, as plain text |
| `fortis help` | The list of commands |

Price warm list changes restart a running node and persist through node
updates. They require a node release that supports `FORTIS_PRICE_WARM_COINS`.
Without an override, `fortis prices list` shows the built-in list, which the
node warms when the price snapshot is enabled. An empty saved list turns
off scheduled coin warming. Removed coins can still be fetched on demand.

The current node enables all nine services by default. Use
`fortis service on ai` to turn AI back on, or `fortis help` to see all
service IDs. The node reports its service state through `/node-services.json`.
Node OS publishes that state in `/node.json`, on the first page, and on
console screen **2**. Current nodes also report their service page and API
paths. The dashboard links to the node's own pages. [Service controls](docs/operating.md#node-service-controls)

Set provider configuration with `fortis env set NAME`. For example,
`docker exec -it fortis-node fortis env set COINGECKO_API_KEY` prompts for
the value without echoing it. The same commands are in **Actions** in
the interactive console. Node OS stores the overrides in private host
state and supplies them to each release at startup. See
[node environment settings](docs/operating.md#node-environment-settings).

Commit updates require a signed build for the selected SHA. The release
store provides indexed builds, and
`fortis update-commit SHA /absolute/path/to/release` accepts a local signed
bundle. [Commit release instructions](docs/releases.md#install-a-build-by-git-commit)

Also on a machine:

| Command | What it shows or does |
| --- | --- |
| `cat /etc/fortis-image` | Which image this is: commit, orchestrator, node release, release key |
| `doas tail -f /var/log/fortis-orchestrator.log` | The orchestrator's log |
| `doas tail -n 200 /var/lib/fortis/state/log/node.log` | The node's log ([docs/operating.md](docs/operating.md)) |
| `doas tail -f /var/log/messages` | The system log, first boot included |
| `/etc/fortis/orchestrator.conf` | The host's settings, edited with `doas` ([docs/releases.md](docs/releases.md) lists the update settings) |

`/health.json` gives monitoring tools the host's health report: every check
of the orchestrator and the node. It answers 200 only when everything is
healthy. `/health` answers with the same status code, and sends a browser to
the first page.

On first start, Node OS checks the FortisNet signed `stable` channel
and installs the newest compatible release it offers. If the channel
index is absent, the landing page says so and the host uses the signed
release bundled in its image when available. The first page and
`/node.json` report later checks and updates.
[docs/releases.md](docs/releases.md) explains all of it.

## Building and releasing Node OS

`main` is protected. Open a pull request for every change, including
documentation, dependency updates and changes to the bundled node.
**Node OS CI** requires the full Docker verification gate, both
orchestrator builds, and a container smoke test on x86-64 and ARM64.
A maintainer reviews the pull request before merge.
[Pull request checks and local reproduction](docs/releasing.md#before-merging-a-pull-request)

A merge to `main` builds the rolling `edge` release. An OS tag such as
`v1.2.3` builds a numbered Node OS release from the tagged commit.
Successful builds publish the images, orchestrator archives, checksums,
SBOMs and build attestations. Use a new version for corrections.
[Tagging a release and verifying downloads](docs/releasing.md#making-a-release)

**Release ownership.** [FortisNet/node-os Releases](https://github.com/FortisNet/node-os/releases)
hosts OS images, orchestrator archives and their verification files.
[FortisNet/node Releases](https://github.com/FortisNet/node/releases)
hosts standalone node executables and signed channel indexes. A node
version uses a bare tag such as `0.0.1` and has its own signing and
promotion process.
[Standalone node release guide](https://github.com/FortisNet/node/blob/main/docs/releasing-node.md)

Node OS images bundle the signed node named by
[`image/node-release.conf`](image/node-release.conf). To select a newer
published node, run `./tools/pin-node-release.sh VERSION` and review
the pin in a Node OS pull request. The tool checks both architectures
with [`image/release-public.pem`](image/release-public.pem), which
matches `release/release-public.pem` in the node repository. Running
hosts discover node updates through the signed channel, independently
of the image pin.
[Image pinning and release ownership](docs/releasing.md#the-node-release-inside-the-images)

## Documentation

| | |
| --- | --- |
| [docs/first-boot.md](docs/first-boot.md) | From a new machine to a running node, step by step, and the settings you can give at creation |
| [docs/images.md](docs/images.md) | The three images, how a disk image differs from a container image, and why Docker cannot boot a disk |
| [docs/operating.md](docs/operating.md) | Host access, service controls, logs, identity, and status reports |
| [docs/wireguard.md](docs/wireguard.md) | Operate the WireGuard service and dashboard, manage or delegate peer changes, debug connectivity, and test in Docker |
| [docs/releases.md](docs/releases.md) | Publishing node releases, how hosts fetch them, automatic updates and their settings, and which releases a host can run |
| [docs/automatic-rollback.md](docs/automatic-rollback.md) | Crash-loop recovery, preserving writes, and a local signed-update Docker walkthrough |
| [docs/maintenance-cache.md](docs/maintenance-cache.md) | HTTPS handover and rollback, cache eligibility, memory and connection budgets, diagnostics, and a Docker test |
| [docs/backup.md](docs/backup.md) | Backup and restore |
| [docs/wallet-recovery-plan.md](docs/wallet-recovery-plan.md) | Proposed wallet failover, sync recovery and host restore |
| [Node and Node OS backlog](https://github.com/FortisNet/node/blob/main/TODO.md) | Deferred network, release and platform work |
| [docs/fortis-did.md](docs/fortis-did.md) | The node's post-quantum identity and the key service that keeps its keys from the node |
| [image/README.md](image/README.md) | Exactly what is in the images, and why |
| [docs/development.md](docs/development.md) | Layout of the code, the gate, release builds and the rules the design keeps |
| [docs/manual-node-debug-test.md](docs/manual-node-debug-test.md) | Build a node from your checkout, copy it into Docker or over SSH, and test it with `fortis update --unsigned` |
| [docs/releasing.md](docs/releasing.md) | What the pipeline builds and publishes, how to check a download, and how a release is made |
| [docs/release-signing.md](docs/release-signing.md) | How node releases are signed and pinned, and what to do when a release, the key or the secret is lost (for people and AI agents) |

## Building

You need Docker, Python 3 and `make`. Compilers and checkers run in
containers the build creates.

```sh
make verify                    # build, test, fuzz and analyse everything; about five minutes
make release VERSION=1.2.3     # the orchestrator for x86-64 and ARM64, into dist/1.2.3/
./image/build-image.sh NODE_RELEASE RELEASE_PUBLIC_KEY dist/1.2.3     # the three images, into dist/image/
./image/test-container.sh fortis-node-os:COMMIT-aarch64               # try one end to end on this computer
```

`NODE_RELEASE` is a signed release of the FortisNet node and
`RELEASE_PUBLIC_KEY` the public half of the key that signed it.
[docs/development.md](docs/development.md) has the details.

### Trying your changes on your own computer

Two ways, without a cloud machine.

**The pages alone**, in a browser, in seconds, without Docker. The
orchestrator's own page code is built with placeholder data for several
situations (a new host, a healthy one, an update on its way, a stopped node),
and rebuilt when you change it:

```sh
python3 tools/homepage_check.py          # http://127.0.0.1:8000/, situations at /scenarios
```

**A whole host in Docker** uses the published image as a base and adds
the orchestrator, `fortis`, and `fortis-keyd` from this checkout. It starts
beside a stand-in certificate authority, obtains a certificate, installs
the bundled node, and serves it over HTTPS.

```sh
./image/build-dev-image.sh fortis-node-os:dev          # choose the Docker tag
./image/test-container.sh fortis-node-os:dev --keep      # starts it, checks it, leaves it running
```

The second command ends by printing the page's address and the container's
name, for example `https://127.0.0.1:50858/` and
`fortis-host-test-93961-node`. Then:

| To do this | Run |
| --- | --- |
| See the first page | Open the printed HTTPS address, including its port. Browsers may warn about the local certificate authority |
| Open the console | `docker exec -it NAME fortis` (`-it` for the interactive screen) |
| Run one command | `docker exec NAME fortis help`, `docker exec NAME fortis status`, and the others in [Every command](#every-command) |
| See every console screen as text | `docker exec NAME fortis console snapshot` |
| See the generated DID and machine ID | Open the Node Identity card or run `docker exec NAME fortis console snapshot`. The smoke test checks both values survive a restart |
| Check the image build metadata | `docker exec NAME cat /etc/fortis-image` |
| Remove it | Run the cleanup command printed by the smoke test |

The development image carries the node release from its published base.
To try your code in that host, follow the [manual node debug test](docs/manual-node-debug-test.md).
To test signing and service controls, follow the [signed manual Docker test](https://github.com/FortisNet/node/blob/main/docs/manual-docker-test.md).

For a repeatable lab with the sibling `node` checkout, use
`python3 tools/dev-lab.py up`, followed by `python3 tools/dev-lab.py update`.
The [quick Docker lab](docs/manual-node-debug-test.md#quick-docker-lab) lists
the options for reusing an image, installing a prebuilt release, choosing
another port, and cleaning up.

## Release and deployment status

The image carries a signed node and follows the FortisNet signed
`stable` release store by default. See the [update settings](docs/releases.md#settings) and
use `/node.json` to check the selected release, update policy, and
services reported by the running node. Current node releases serve that
report over HTTPS. The host page server serves it while the node is down.

Use the [first-boot guide](docs/first-boot.md) for public certificate
requirements and local testing. The startup profile and its defaults come
from [first_boot.cpp](orchestrator/first_boot.cpp). Controller limits and
settings come from `Configure` in
[native_update.cpp](orchestrator/native_update.cpp). Check the release's
source and its deployed configuration for the values in use.

The source-built Linux kernel is part of the x86-64 disk build. The
musl, BusyBox, crun, nftables, WireGuard tools, e2fsprogs, OpenSSH, and
Limine source recipes produce separately verified candidates. Installing
these candidates in release images is pending signed package integration.
[Source build status](docs/sources.md#phase-3-userspace-candidates)

The updater installs node releases. Updating the kernel, system userspace,
or orchestrator requires a replacement host image. Plan volume retention
and recovery before replacing an image. See
[wallet continuity and recovery](docs/wallet-recovery-plan.md) for the
next milestones and the [shared backlog](https://github.com/FortisNet/node/blob/main/TODO.md)
for longer-term work.

## Contributing

Changes are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to
build, what the gate checks and what a change needs before it can be
merged, and [GOVERNANCE.md](GOVERNANCE.md) who decides. Please read the
[code of conduct](CODE_OF_CONDUCT.md). Changes between releases are in
[CHANGELOG.md](CHANGELOG.md).

## License

[Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE).

---

[FortisNet](https://fortisnet.io) | [Blockchain](https://blockchain.fortisnet.io) | [XFN](https://token.fortisnet.io) | [Wallet](https://wallet.fortisnet.io)
