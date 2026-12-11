# Node releases: publishing, fetching and automatic updates

Node releases reach a host from a **release store**: plain files served over
HTTPS. The store is not trusted. Only signatures are, checked against the
public keys installed on the host. Where a file came from never matters;
who signed it does.

A host with a store installs the newest release it can run **by itself**: on
its first start, and from then on whenever a newer one is published. A host
without a store installs the release that came with its image and afterwards
only what an operator gives it. Node OS defaults to the signed `stable`
channel hosted in [FortisNet/node releases](https://github.com/FortisNet/node/releases).
An explicit empty `FORTIS_NATIVE_RELEASE_STORE=` opts out of remote checks. The previous official shorthand
`github:FortisNet/node-os` is redirected by the controller to the new
repository. Custom stores keep their own addresses.

## What a store holds

A store has a **release list** (also called the index) and, for every
release on it, three files: the program `fortis-node`, its `manifest` and
the manifest's signature. There are two ways to lay these out.

**As a tree**, for any object store or static file host that honours range
requests. Set `FORTIS_NATIVE_RELEASE_STORE=https://host/path`:

```
STORE/ARCH/index                         the release list
STORE/ARCH/index.sig                     signature over the exact list bytes
STORE/ARCH/index-v3                       versioned release list
STORE/ARCH/index-v3.sig
STORE/ARCH/releases/VERSION/manifest     as written by the node's release build
STORE/ARCH/releases/VERSION/manifest.sig
STORE/ARCH/releases/VERSION/fortis-node
```

**Flat**, for the downloads of GitHub releases, where a folder is one
release and cannot hold another folder. Set
`FORTIS_NATIVE_RELEASE_STORE=flat:https://host/prefix`:

```
PREFIX/node-channel-CHANNEL/index-ARCH
PREFIX/node-channel-CHANNEL/index-ARCH.sig
PREFIX/node-channel-CHANNEL/index-v3-ARCH
PREFIX/node-channel-CHANNEL/index-v3-ARCH.sig
PREFIX/VERSION/fortis-node-ARCH
PREFIX/VERSION/fortis-node-ARCH.manifest
PREFIX/VERSION/fortis-node-ARCH.manifest.sig
```

`VERSION` is the exact version in the signed index and manifest. For
example, version `0.0.2` uses GitHub release tag `0.0.2`.
`FORTIS_NATIVE_RELEASE_STORE=github:OWNER/REPO` is short for
`flat:https://github.com/OWNER/REPO/releases/download`. The channel index
and its signature are assets on a release such as `node-channel-stable`.
Deploy a Node OS build with these exact-version URLs before adding new
bare-tag releases to the channel. Old releases with a tag different from
their manifest version can still be installed from a verified local
release folder or bundled by an explicit image pin.

`ARCH` is the processor architecture, `x86_64` or `aarch64`. A release is
built and signed once for each, under the same version, and each
architecture has its own list. A host reads only the files of its own
architecture, and refuses a release built for the other one.

A store may answer a request with a redirect to another HTTPS address;
GitHub does so for every download. A host follows up to five redirects for
one file, to `https` addresses only, with the same size limits as before.
The program is downloaded in pieces, and each piece is asked for afresh.

## The release list

```
format=3
sequence=8
published_ms=1764000000000
expires_ms=1766592000000
channel=stable
release<TAB>VERSION<TAB>MANIFEST_SHA256<TAB>EXECUTABLE_BYTES<TAB>HOST_INTERFACE<TAB>MIN_NODE_OS_VERSION<TAB>MAX_NODE_OS_VERSION
```

One `release` line for each release, oldest first; the last line is the
newest. The header lines come in exactly this order.

| Line | Meaning |
| --- | --- |
| `sequence` | Increases with every publication. A host never accepts a list with a lower number than one it has accepted, nor a different list under the same number |
| `published_ms` | When the list was signed, in milliseconds since 1970 |
| `expires_ms` | From this moment on, hosts refuse the list. Whoever controls the store could otherwise serve one old, validly signed list for ever and so hide every later release. Publish again before a list expires, even when there is no new release |
| `channel` | Which hosts the list is for: `stable` or `edge`. A host follows one channel (`FORTIS_NATIVE_CHANNEL`, `stable` unless set) and refuses a list for another |
| `HOST_INTERFACE` | What the release needs from its host |
| `MIN_NODE_OS_VERSION` | Oldest supported Node OS version, inclusive. A dash means the release uses the host interface alone |
| `MAX_NODE_OS_VERSION` | Newest supported Node OS version, inclusive. A dash means the upper end is open |

**Having exactly two channels, `stable` and `edge`, is provisional.** Their
names, their number and what each one promises are not settled and are
expected to change.

The updater first requests the format 3 asset. A 404 allows it to try the
legacy name until it has accepted a format 3 list for that channel. Missing
signatures, invalid indexes and download errors fail the check. The legacy
format 2 list omits the two version columns and contains only releases with
no version bounds. Publishers sign and refresh both lists so older hosts can
continue to update to interface-compatible legacy releases.

Hosts still accept the older **format 1**: the first three header lines and
`release` lines without the last field. Such a list never expires, names no
channel, and every release on it is taken to need host interface 1.

## Which releases a host can run

A node release needs things from its host: how its listening sockets are
handed over, where its certificates and its pages are, and so on. Together
these are the **host interface**, and it has a number.

- A release's manifest may say `host_interface=N`: the one number it was
  built against. A manifest that does not say means 1.
- Read a host's supported range in `/node.json` or `fortis status`.
  The orchestrator refuses an incompatible release before launching it and
  reports which interface the release needs.
- The number goes up only when the node needs something new from its host.
  An orchestrator that learns a new number keeps offering the previous one.

A format 3 release manifest adds a minimum Node OS version and can specify
a maximum. Both are inclusive. Node OS compares these numeric versions
against the version built into the local controller. A development or
pre-release controller without a stable numeric version skips bounded
releases. The host interface check still applies.

Node OS scans the signed list for the newest compatible release. It checks
the bounds before fetching the candidate, and verifies the signed manifest
against the list before starting it. A manifest is also checked during manual
installation and when starting an installed release. Automatic selection
keeps the running release when the only compatible entries precede it on the
list. Preflight, readiness and rollback remain in effect for failures the
declared compatibility checks cannot predict.

## Automatic updates

With a store set, the supervisor does this by itself while the node runs:

```mermaid
flowchart TD
    A["Time for a check<br/>every 10 minutes unless set otherwise"] --> B["Download the list<br/>as an unprivileged user"]
    B --> C{"Signed by a key in this image?<br/>This host's channel? Not expired?<br/>Not older than the last one?"}
    C -- "no, or the store does not answer" --> D["Nothing changes<br/>ask again at the next check"]
    C -- "yes" --> E["Choose the newest release<br/>whose host interface this host offers"]
    E --> F{"Already running, or<br/>failed to install here before?"}
    F -- "yes" --> G["Nothing to do"]
    F -- "no" --> H["Wait a random time<br/>at most five minutes unless set otherwise"]
    H --> I["Download and verify the release"]
    I --> J["Install it like any update:<br/>backup, switch, observe"]
    J -- "holds" --> K["The new release runs"]
    J -- "does not hold" --> L["The release before runs again<br/>this one is not tried again"]
```

- **The newest it can run.** The last release on the list whose host
  interface this host offers. Newer ones it cannot run are skipped and
  named on its pages.
- **A random wait.** Between finding a release and installing it, a host
  waits a random time, so that the hosts of a network do not all download
  and restart in the same minute. The time is chosen once and kept across
  restarts. When it has come, the list is asked for once more, so a release
  that was withdrawn meanwhile is not installed.
- **The same care as any update.** The download is verified as below, then
  installed by the same steps as `fortis update`: backup, switch, observe,
  and back to the release before if the new one does not hold.
- **A failed install is not repeated.** A release whose install was started
  and did not complete is not tried again automatically, whatever the
  reason was. An operator can still install it with `fortis fetch` and
  `fortis update`. The next release published is installed as usual.
- **An unreachable store changes nothing.** The running node is not
  touched, the host is not reported unhealthy because of it, and the store
  is asked again at the next check.
- **Only while the node runs.** An install is never what starts a node that
  is stopped.
- **On first start** a new host asks the store before it installs the
  release in its image, and installs the newest release at once, without
  the random wait. If the store does not answer within about a minute, or
  has nothing newer that the host can run, the release in the image is
  installed as before and the regular checks take over. If the channel index
  is absent, the landing page reads “No signed node release is available
  on this channel yet.” A host with no bundled release waits for the next
  check.

Automatic installation is on by default when a signed release store is
configured. The supervisor checks that store every ten minutes by default
while the node runs. It checks for the newest compatible signed artifact on
the configured channel. The rollout delay spreads installs across hosts.

```sh
fortis auto-update status
fortis auto-update off
fortis auto-update on
```

The saved CLI preference overrides `FORTIS_NATIVE_AUTO_UPDATE` and survives
a restart. The interactive console offers both switches under **Actions**.
With installation off, scheduled checks still report available releases.
Enabling installation schedules a fresh check on the next supervisor tick.

### What the host shows

The first page says in a sentence what the host is doing about releases: looking, found one and when it will be installed,
downloading, verifying, installing, or which newer release it skipped and
why. `/node.json` says the same for tools:

```json
{
  "schemaVersion": 1,
  "generatedMs": 1764000300000,
  "running": {"version": "1.2.3", "sha256": "…", "hostInterface": 1, "sinceMs": 1764000000000},
  "host": {"nodeOsVersion": "0.1.0", "architecture": "x86_64", "runsIn": "machine",
           "hostInterfaceMin": 1, "hostInterfaceMax": 1, "channel": "stable",
           "automaticUpdates": true, "store": "github:OWNER/REPO"},
  "update": {"state": "waiting",
             "candidate": {"version": "1.2.4", "hostInterface": 1, "bytes": 61234567},
             "installInSeconds": 140, "downloadedBytes": null,
             "lastCheckMs": 1764000290000, "nextCheckMs": 1764000440000,
             "message": "Found release 1.2.4. It will be installed in about 2 minutes."},
  "skipped": [{"version": "2.0.0", "reason": "needs host interface 2; this Node OS offers 1 to 1"}],
  "history": [{"version": "1.2.3", "sha256": "…", "result": "installed", "reason": "none", "atMs": 1764000000000}]
}
```

| Field | Meaning |
| --- | --- |
| `running` | The installed release, or `null` when none is. `sinceMs` is when its process started, `null` while it is stopped for a moment |
| `host` | This Node OS: its version, the host interfaces it offers, the channel it follows, whether it updates by itself, and the store as it was configured (`null` when none is) |
| `update.state` | `off` (no store, or automatic updates switched off), `idle`, `looking`, `waiting`, `downloading`, `verifying`, `installing` or `failed` (the last check or install did not succeed; `message` says which and why) |
| `update.candidate` | The release chosen to be installed next, or `null` |
| `update.installInSeconds` | While `waiting`: seconds until the install. Otherwise `null` |
| `update.downloadedBytes` | While `downloading`: how much has arrived. Otherwise `null` |
| `update.lastCheckMs`, `nextCheckMs` | When the store last gave an acceptable list, and when it is asked next |
| `skipped` | Newer releases that were not taken, newest first, each with the reason |
| `history` | The last few installs (`installed`), rollbacks (`rolled-back`) and refusals (`refused`), newest first |

`/node.json` answers 200 when the report is available. It records update
state separately from health, so an available release or unreachable
store does not make a host unhealthy. While no node runs
the page server serves it. Current node releases serve the same file over
HTTPS while running. See [the contract with the node](development.md#the-contract-with-the-node).

### Rollback and database recovery

An update stages and preflights the candidate before asking the running
node to drain. Current nodes stop admitting new requests at shutdown and
give admitted work a bounded response window. Node OS waits for a clean
exit before taking the database backup and handing over the volume.

A release built for host interface 2 starts with a private loopback readiness
listener. The keeper activates the public listener after the controller has
checked the executable, database health, and application routes. Interface 1
releases use their original startup path. Upgrade Node OS before deploying
an interface 2 release to a host that only offers interface 1.

For an authenticated catalog check, enroll a dedicated probe device and set
`FORTIS_NATIVE_READINESS_TOKEN_FILE` to its bearer token file. Use HTTPS and
an administrator-owned file with permissions `0600`. Keep the network
catalog enabled. An update replacing a running node checks the token before
stopping it and again on the candidate's loopback listener before activation.
The credential stays out of the node's environment and public reports.

The verifier checks the signed manifest, streams the executable through
SHA-256 and reads bounded windows of ELF metadata from the same file
descriptor. The controller still verifies the copies used at each staging
and installation boundary.

The update stops the node, takes a consistent backup of its full data
directory and starts the selected release on the same persistent volume.
The node has already synced acknowledged writes. The new process rebuilds
its in-memory index from the log and fills application caches as it reads
durable data. Cache entries that existed only in the old process start fresh.
[Node storage and cache behavior](https://github.com/FortisNet/node/blob/main/docs/architecture.md#5-storage)

Automatic rollback selects the previously verified binary and keeps the
current database. This preserves writes acknowledged by the candidate.
After initial observation passes, a persistent crash watch can still roll
back a newly accepted release and make the signed release selector skip it.
[How the crash watch works and how to test it in Docker](automatic-rollback.md)

Before releasing a storage-format change, verify that the previous
binary can open and read the candidate's writes during the rollback
window. Use an explicit [database restore](backup.md) to replace the data
after an operator decides which recovery point to use.
[Wallet continuity and recovery plan](wallet-recovery-plan.md)

## By hand

The operator's commands work with or without automatic updates:

```sh
fortis releases          # check the store, list what it offers
fortis fetch VERSION     # download and stage one release
fortis update VERSION    # install a staged release
fortis update-commit SHA # fetch and install a signed main-commit build
```

`fetch` only stages; the operator decides when to run `update`, which then
does what an update always does: preflight, backup, switch, observe, and
roll back on failure.

### Install an unsigned local debug build

Use this on a development host to try a locally built node before it has a
release signature. The option is off by default.
The [manual node debug test](manual-node-debug-test.md) walks through building
the executable, uploading it in Docker or over SSH, and checking the running
version.

1. On an existing test host, set
   `FORTIS_NATIVE_ALLOW_UNSIGNED_LOCAL_RELEASES=1` in the administrator-owned
   `/etc/fortis/orchestrator.conf` (mode `0600`). For a new test container,
   set the same environment variable at first boot.
2. Use a distinct build version, such as `local-debug-1`, when packaging
   the node. Put the resulting `fortis-node` and `manifest` in a local
   folder on the host. In Docker, use `docker cp` to copy them inside the
   container before installing.
3. Run the debug install with the absolute path to that folder.

   ```sh
   doas fortis update --unsigned /tmp/local-node-release
   docker exec -e FORTIS_NATIVE_WAIT_LOCK=1 fortis-node \
     fortis update --unsigned /tmp/local-node-release
   ```

Node OS checks the manifest, executable hash and size, processor architecture,
runtime and host compatibility, and runs the usual preflight and rollback
checks. It records `signatureVerified: false` in deployment history and
stores the exact manifest fingerprint in its installed release directory.
Restarts continue to check the fingerprint and executable. The host opt-in
must stay enabled while that unsigned build is selected.

GitHub downloads, bundled node releases, commit installs and ordinary
`fortis update` commands still require signatures. If you want the debug
version to stay selected, turn off automatic updates on the test host with
`fortis auto-update off`. To finish the session, install a signed release
before removing the debug opt-in, then restore automatic updates if you
changed them.

### Install a build by Git commit

Pass the full 40-character commit SHA to `fortis update-commit SHA`. In
the console, open **Actions**, press **U** and enter `commit:SHA`.
The command looks for `commit-SHA` among staged releases or in the
configured signed release list, then checks that the signed manifest
names the same source commit before installing it.

On a trusted build machine, fetch `origin/main` in the **FortisNet/node**
checkout and check out the selected commit. Verify that
`git merge-base --is-ancestor HEAD origin/main` exits successfully, run the
node verification gate and build with
`make native-release VERSION="commit-$(git rev-parse HEAD)"`. Submit it
through the normal signing workflow. The workflow checks main ancestry
and both manifests before approval. Publish the signed release to the
release list your host uses, or copy the signed folder for its architecture
to the host and run `fortis update-commit SHA /absolute/path/to/release`.

Commit builds are selected manually by this updater. To stay on the
selected commit, run `fortis auto-update off`. Keep commit builds in a
separate store or channel while older hosts share an automatic update list.

## What is checked, and by whom

- **The part that talks to the network installs nothing.** Lists and
  releases are downloaded by an unprivileged process that gives up
  administrator rights first and can only write its own staging folder.
- **The administrator side verifies everything it was handed:** the list's
  signature; that the list is for this host's channel and has not expired;
  that it is not older than one already accepted, and not a different list
  under the same sequence; that the downloaded manifest is the one the list
  names; then the release's own signature, hash, size, architecture, storage
  format and host interface, on a private copy that cannot be swapped
  afterwards. Anything that fails is discarded and the running node is not
  touched.
- **Two keys.** A release or list may be signed by the release key or, when
  `FORTIS_NATIVE_RECOVERY_KEY` is set, by an offline recovery key, so a lost
  release key can be replaced without reinstalling hosts.

## Publishing

The official signed node releases and channel indexes are published in
`FortisNet/node`. Use its **Publish signed node channel** workflow to
publish or renew an official index. Use the Node OS repository for OS
artifacts and image pins.
[Official release steps](https://github.com/FortisNet/node/blob/main/docs/releasing-node.md#3-promote-the-release-to-the-stable-channel)

On the signing machine, [tools/publish_release.py](../tools/publish_release.py)
can prepare a local or custom release store. It adds a signed release to
a local copy and signs a list with the next sequence number. Upload the
result to the configured custom store.

```sh
tools/publish_release.py STORE_FOLDER RELEASE_FOLDER PRIVATE_KEY
tools/publish_release.py --layout flat --channel edge --expires-days 14 STORE_FOLDER RELEASE_FOLDER PRIVATE_KEY
```

| Option | Meaning |
| --- | --- |
| `--layout tree` or `flat` | Which of the two layouts to write. `tree` unless given. With `flat`, each folder written is one GitHub release, named by its tag, and its files are that release's assets |
| `--channel stable` or `edge` | The channel the list is for. `stable` unless given. In the flat layout each channel has a folder and a list of its own |
| `--expires-days N` | How long hosts accept the list. 30 unless given |
| `--format 1` | Write the older list format |

The host interface of each release is read from its manifest. Never restore
an old copy of the store folder and publish from it: the sequence would
repeat, and hosts would refuse the list.

## Settings

All are in `/etc/fortis/orchestrator.conf`. On a new machine they can be
given at creation ([image/README.md](../image/README.md#settings-at-creation-when-wanted)).

| Setting | Meaning | Unless set |
| --- | --- | --- |
| `FORTIS_NATIVE_RELEASE_STORE` | The store: `https://host/path`, `flat:https://host/prefix` or `github:OWNER/REPO` | `github:FortisNet/node` |
| `FORTIS_NATIVE_CHANNEL` | The channel to follow: `stable` or `edge` | `stable` |
| `FORTIS_NATIVE_AUTO_UPDATE` | `1`: install the newest release the host can run by itself. `0`: only what the operator installs | `1` |
| `FORTIS_NATIVE_UPDATE_CHECK_SECONDS` | How often the store is asked, 30 to 86400 | `600` |
| `FORTIS_NATIVE_UPDATE_DELAY_SECONDS` | The longest random wait before an install, 0 to 3600 | `300` |
| `FORTIS_NATIVE_READINESS_TOKEN_FILE` | Private file containing the probe device bearer for an authenticated catalog check on interface 2 updates | No credential check |
| `FORTIS_NATIVE_FETCH_STATE`, `FORTIS_NATIVE_FETCH_USER` | The folder and the user of the unprivileged process | `/var/lib/fortis-fetch` (a host made from an image is given `/var/lib/fortis/fetch`), `10004` |
| `FORTIS_NATIVE_RECOVERY_KEY` | A second public key that may sign lists and releases | None |

One gap remains with a format 1 list, which never expires: whoever controls
the store can keep serving an old, validly signed one and so hide newer
releases. The date of the last accepted list is in `/health.json` and
`fortis status`.
