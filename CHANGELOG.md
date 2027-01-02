# Changelog

What changed for someone who runs a node or builds the images. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and version
numbers follow [Semantic Versioning](https://semver.org). Until 1.0.0,
anything may change between minor versions.

FortisNet Node releases use the exact version as their tag and have
their own history in the node repository.

## Unreleased

## [0.21.3] - 2027-01-02

### Fixed

- On VPN gateways, the registration agent sends signed health reports
  earlier to give slower links more time to reach the directory. It targets
  a reading age of 12 seconds and keeps the 20-second expiry. A stalled
  check still removes the gateway from new connection choices.
- The disk image includes the updated agent in the signed gateway package.
  The VPN transport and the bundled Node 0.0.12 release are unchanged.
  VPN remains disabled on a new installation until the operator enables it.

## [0.21.2] - 2027-01-02

### Fixed

- VPN gateways refresh their directory registration sooner when the latest
  health reading is already several seconds old. This reduces brief gaps
  in discovery while retaining the 20-second freshness requirement.
- The signed gateway package includes the updated registration agent.
  Existing installations need an updated image to use it.

The 0.21.1 tag did not produce a release. Its build carried a development
version, so the release verification step rejected it.

## [0.21.0] - 2027-01-02

### Added

- [Adaptive memory management](docs/adaptive-memory.md) for Node OS VMs.
  Use `fortis memory` to inspect and adjust encrypted disk swap and ZRAM.
  Automatic ZRAM requires two effective CPUs and stays below 25% of usable
  RAM. Hosts below 4 GiB can reserve 1, 2 or 4 GiB of encrypted swap.
- The host overview shows memory protection. Managed VPN gateways reduce
  admission under memory pressure and gradually restore it after recovery.
  Existing connections and the operator's configured slot limit stay in place.

## [0.20.0] - 2027-01-01

### Changed

- New gateway installations trust four independent production management
  keys. The private qualification keys cannot operate these installations.
  VPN remains disabled until the operator enables it.
- The issuer can drain and retire confirmed deleted gateways and keep
  their history. A new Droplet reusing an IP must prove a new identity.

### Added

- On DigitalOcean, the console and its snapshot show the vendor distribution
  profile automatically. Ambiguous import labels appear as unknown.

## [0.19.1] - 2027-01-01

### Fixed

- Stage 3.31 uses the primary public IPv4 address for ticketless enrollment
  on DigitalOcean Droplets with or without a reserved IP.
- The private qualification issuer now resumes its own drain after a
  certificate change. An operator's maintenance drain stays in effect.

### Added

- Optional isolated monitor keys for [private tunnel qualification](tools/gateway/TICKETLESS.md).
  VPN remains disabled on first boot. The qualification image is for testing.

## [0.19.0] - 2026-12-31

### Added

- Stage 3.30 lets an operator request managed VPN enrollment from an
  approved DigitalOcean gateway image with `fortis vpn enable`. No
  per-machine secret, tag or preassigned network address is required.
- The C++23 issuer discovers eligible requests, pins the SSH host via
  HTTPS, verifies registration evidence, assigns independent monitors
  and supplies the regional fleet with inventory and certificate status.
  [Deployment and qualification](tools/gateway/TICKETLESS.md) are separate
  from installing the image. VPN remains off on a fresh boot.

## [0.18.0] - 2026-12-31

### Added

- Stage 3.29 packages the VPN certificate and gateway guards on gateway
  disks. Managed droplets can enroll through a one-use first-boot ticket.
  Ordinary images keep VPN off. The issuer checks cloud ownership, pins
  the host and matches the enrollment before approving a pending gateway.
- `doas fortis vpn lifecycle` reports the local certificate state. The
  [provisioning guide](tools/gateway/README.md) covers issuer setup,
  monitoring, failure recovery and the release qualification matrix.

## [0.17.0] - 2026-12-31

### Added

- Stage 3.26 adds regional VPN gateway enrollment. On a fresh machine,
  `doas fortis vpn enable` creates a local key and an enrollment request.
  The gateway stays off until the issuer installs an approved configuration.
- `doas fortis vpn quiesce` checks that the gateway is draining and has
  no connected clients before stopping it for certificate replacement.
  The key and enrollment survive maintenance.
- The [gateway guide](docs/global-vpn-gateway.md) covers prerequisites,
  approval, health checks and retirement. The image retains Node 0.0.12
  and the runtime security updates from v0.16.1.

## [0.16.1] - 2026-12-31

### Security

- BusyBox wget clears URL credentials when following a redirect to a new
  absolute URL (CVE-2026-157325). Relative paths still work with authentication.
  Both BusyBox profiles exclude the httpd applet (CVE-2026-157324).
- The Node OS controller and runtime OpenSSL libraries include the upstream
  RFC 3779 verification fix (CVE-2026-120664). The separately signed Node
  payload remains at 0.0.12. See the [security review](docs/runtime-security-0161.md).

## [0.16.0] - 2026-12-31

### Changed

- The VM disk and both container images bundle signed FortisNet Node
  `0.0.12`. A new host can install this version even when it cannot reach
  the release store. With automatic updates enabled, a reachable store can
  supply a newer compatible signed release.
- The x86-64 VM includes the DTLS 1.3 FortisWire gateway and a matching
  kernel driver with an 8,192-record replay window. The gateway stays
  off until configured. Check client compatibility before switching an
  existing gateway to DTLS 1.3.

### Added

- Operators can check the installed gateway with `fortis vpn protocol`
  and inspect recent transport measurements with `fortis vpn transport`
  and `fortis vpn transport history`.

## [0.15.0] - 2026-12-30

Node OS images bundle signed FortisNet Node `0.0.11`.

### Added

- The x86-64 disk image has every program a FortisWire gateway needs: the
  access list receiver, the registration agent, the health receipt program and
  the capacity guard. They stay off until an operator sets up the gateway.
  [Programs beside the gateway](docs/fortiswire-managed-gateway.md#programs-beside-the-gateway)

### Changed

- Every FortisWire gateway is set up the same way. The capacity guard
  and health timers no longer name a host.
  [Discovery guide](tools/fortiswire/discovery/README.md)

### Removed

- The setup for the two London hosts: their runbook, gateway package, move
  script, firewall layout and test tools. A host with the older chroot layout
  needs Node OS `0.14.0` or earlier.

## [0.14.0] - 2026-12-29

Node OS images bundle signed FortisNet Node `0.0.11`.

### Added

- The host records its own CPU, memory, disk and network measurements, and
  VPN gateway counters where the gateway is enabled. It keeps up to 30 days
  and stays below 50 MB. See [observability](docs/observability.md).

## [0.13.0] - 2026-12-29

Node OS images bundle signed FortisNet Node `0.0.11`.

### Added

- A TCP accelerator for the managed FortisWire gateway, on by default. It
  speeds up web downloads for customers on lossy or distant connections.
  `fortis vpn accelerator off` turns it off and `on` turns it on again,
  without restarting the gateway.
  [TCP accelerator](docs/fortiswire-managed-gateway.md#tcp-accelerator)
- A signed package and a reversible script that move the two London VPN hosts
  to the native gateway without replacing their disks. Removed after `0.14.0`.

### Changed

- The x86-64 disk image carries the signed FortisWire gateway built from
  `c6331422`. Besides the TCP accelerator it brings live capacity management,
  coordinated failover, up to 256 channels and a larger receive queue. The
  gateway itself stays off until an operator sets it up.

### Fixed

- The FortisWire health receipt works on a native gateway. It looked for a
  firewall table that only the older London layout has, so every report from a
  native gateway was refused.

## [0.12.0] - 2026-12-27

Node OS images bundle signed FortisNet Node `0.0.9`.

### Added

- The x86-64 disk image includes a signed FortisWire gateway, built from the
  commit pinned in `image/fortiswire-gateway.conf`. It is off by default and
  for qualification only. An operator has to add certificates, a gateway
  configuration and firewall rules before enabling it. Container images do
  not include it. [Managed gateway](docs/fortiswire-managed-gateway.md)
- **Sign FortisWire gateway** builds the gateway package from a commit on
  FortisWire `main` and signs it with the release key after approval. Image
  builds check the pinned hash, the signature and every file.
  [Release signing](docs/release-signing.md#signing-the-fortiswire-gateway)

### Fixed

- Images can include the current FortisWire gateway package again. The
  package check accepts the notices and source revisions that its workflow
  now adds, and the disk carries them.
- An enabled FortisWire exit gateway passes traffic again after a reboot.
  Process 1 turns on IPv4 forwarding when it starts the gateway and turns it
  off when the gateway is disabled. Hosts without a gateway are unchanged.

## [0.11.0] - 2026-12-25

Node OS images bundle signed FortisNet Node `0.0.9`.

### Changed

- The x86-64 kernel is the signed package `6.18.66-r4`. Its FortisWire
  driver adds an optional batch interface: a gateway worker that supports
  it seals or opens up to eight records per kernel entry. Older workers
  keep the single-record calls. [Driver](image/kernel/fortiswire/README.md)
- The FortisWire driver accepts the longer negotiated session lifetime of
  adaptive sessions and keeps the existing short profile.
- The optional FortisWire service tools verify identities with pinned
  FortisAuth, authenticate gateway monitors, measure gateway quality,
  support opt-in backup gateways, leave the monitor out of tunnel counts
  and verify device renewal grants. The stock VM still requires separate
  gateway provisioning.
- CI runs the seven verification stages in parallel on both architectures
  with pinned, signed compiler packages.

### Added

- Image assembly checks the kernel source, configuration, driver and
  signed package pins against one release receipt before it starts.
  Offline tools prepare and independently verify a kernel-only snapshot
  update. [Kernel](docs/kernel.md#updating-the-signed-kernel-with-fortiswire)

## [0.10.0] - 2026-12-16

Node OS images bundle signed FortisNet Node `0.0.9`.

### Changed

- CI verifies signed x86-64 and ARM64 test hosts and shares one compiler
  per architecture within each source workflow. [Qualification](docs/ci-images.md)
- The optional FortisWire service tools now include C++23 registration,
  account recovery and reserved monitoring capacity. The stock VM still
  requires separate gateway provisioning.

### Fixed

- New default QCOW2 builds keep node state on the root disk, so a fresh
  Droplet can start SSH and the Node without an attached volume. Existing
  detached-state profiles continue to require their labelled disk.
- EFI mounts use VFAT's UTF-8 conversion and preserve case-insensitive
  loader lookup without the kernel charset warning.

## [0.9.0] - 2026-12-13

Node OS images bundle signed FortisNet Node `0.0.9`.

### Removed

- Removed the optional WireGuard service, dashboard, CLI, firewall hooks,
  userspace tools and x86_64 VM driver. Operators must migrate clients,
  revoke outstanding leases and disable the old service before upgrading.
  Existing data volumes and keys are not erased. The IPs tab is now 9,
  with 0 retained as a shortcut. No replacement VPN is enabled.
  [Kernel checks and upgrade scope](docs/fortiswire-kernel-check.md)

### Changed

- The default x86-64 VM and both container images now assemble from
  signed Fortis root archives. Hosted builds fetch pinned source inputs
  from FortisNet Packages first and verify them against the source catalog.
- The default VM uses Fortis init and first-boot provisioning, plus a
  reduced BusyBox profile. The default VM and containers update through
  image replacement and carry no on-host APK tools.
- The default VM keeps Node identity, data, and backups on a separate
  ext4 volume labelled `fortis-state`. Existing single-disk installations
  should migrate their state before replacing the boot image.
  [State-volume rollout and rollback](docs/state-volume-rollout.md)

### Fixed

- The Node worker receives the sandbox socket and application endpoints
  when the host has sandbox support enabled.

## [0.8.0] - 2026-12-11

Node OS images bundle signed FortisNet Node `0.0.9`.

### Added

- The Node updater reads minimum and optional maximum Node OS versions
  from the signed release and channel metadata. It skips incompatible
  candidates before downloading or starting their executables. If no
  compatible update is available, the running Node continues serving.
- Administrators can set the Node HTTPS keep-alive idle timeout through
  Node OS.

## [0.7.0] - 2026-12-09

Node OS images bundle signed FortisNet Node `0.0.8`.

### Changed

- The orchestrator's HTTPS client reuses TLS connections (ported from the
  node's client). Certificate requests, release downloads and the
  maintenance-cache warmer skip the TLS handshake when they call the same
  host again. Readiness and health checks of the node still open a new
  connection each time, so they test the node's listener and certificate
  as they are now.

## [0.6.0] - 2026-12-08

Node OS images bundle signed FortisNet Node `0.0.5`.

### Added

- Discover the host location from first-boot metadata on DigitalOcean,
  AWS EC2, Google Compute Engine, Azure, and Oracle Cloud. Show the ISO
  country code beside the HTTPS IPs and report the location in
  `/node.json` and `/health.json`.
- Manage a second public HTTPS IPv4 address with `fortis ip` or the
  **IPs** tab. This also works for a Reserved IP attached after first boot.

### Documentation

- Explain DigitalOcean disk image imports and how to restore an HTTPS
  domain after rebuilding a Droplet.

## [0.5.0] - 2026-12-07

Node OS images bundle signed FortisNet Node `0.0.4`.

### Added

- Dedicated native hosts can opt into a WireGuard IPv4 exit. Active
  leases receive an exit profile when forwarding is ready.
- Discover the original public IPv4 alongside a DigitalOcean Reserved IP.
  With a compatible Node release, serve HTTPS on both certified IPs and
  show them in the landing page footer.

### Changed

- Maintenance HTTPS requires TLS 1.3 and prefers `X25519MLKEM768`.
  The bundled Node release controls the same policy during normal service.

## [0.4.0] - 2026-12-06

Node OS images bundle signed FortisNet Node `0.0.3`.

### Added

- First boot can discover the public IPv4 address on DigitalOcean, AWS,
  Google Cloud and Azure. DigitalOcean prefers the assigned Reserved IP.
  [Cloud public IPv4 detection](docs/RESERVED_IP.md)
- Manage the node's HTTPS hostname with `fortis domain list`, `add`, and
  `remove`. A running node restores its previous settings if the new
  hostname cannot be validated.
- The landing page links to the public IP address and DNS name served
  by the node over HTTPS.

### Changed

- Builds reuse the verified kernel when its source, configuration and
  toolchain match. Documentation-only pull requests skip image builds, and
  every push to `main` still builds and tests the release images.

## [0.3.0] - 2026-12-05

Node OS images bundle signed FortisNet Node `0.0.3`.

### Added

- `fortis prices list`, `add`, and `remove` manage scheduled USD price warming.
  The list persists through Node updates, and an empty list disables warming.
- `fortis data_backup` captures a live checkpoint of the primary and price
  databases. `fortis backup-dir` reports the configured backup directory.
  The backup plan runner can send encrypted copies to Restic.
  [Backup guide](docs/backup.md)

### Changed

- Service controls use IDs and defaults reported by the installed Node.
  Node OS saves preferences by ID and restores the previous settings if a
  running Node rejects a change.
- The full `fortis` command reference lives in
  [the operator command guide](docs/commands.md).

## [0.2.0] - 2026-12-03

Node OS images bundle signed FortisNet Node `0.0.1`.

### Added

- Managed WireGuard peer leases, renewal, traffic limits, and a host dashboard.
  The pilot starts disabled. Mobile enrollment requires a compatible node
  release.
- The `fortis` operator console and service controls for compatible node
  releases. The console shows the running release, identity, services, and
  host health. [Operator guide](docs/operating.md)
- A local Docker development lab can install a node from a checkout or
  an existing package and verify the running version over HTTPS.
  [Docker lab](docs/manual-node-debug-test.md#quick-docker-lab)
- Firewall reporting and a bounded cache for selected HTTPS responses
  while a node update is in progress.
  [Maintenance cache](docs/maintenance-cache.md)
- The sandbox runs an agent's own application
  ([docs/sandbox.md](docs/sandbox.md)). A request (`schemaVersion` 2) can
  name one program file by its SHA-256; the node leaves the file in a spool
  directory and the job finds it read-only at `/bundle`. A job can have a
  disk of a fixed size at `/work`. Output can be `rolling`, which keeps the
  newest bytes of a program that never stops, and can be limited to a rate
  that slows the program down instead of stopping it. The broker gained
  four operations: read output from a position, extend a running job's time
  limit, remove a finished job, and report its features and limits. A
  job's record says why it ended (`reason`). Version 1 requests and older
  nodes work as before.
- A sandbox job can answer HTTP requests without having a network
  (`httpEndpoint`): it listens on a Unix socket in a directory that only the
  node can enter. Program files are kept under their hash
  (`programStoreMiB`), so an application is started again without another
  upload. The broker's `features` lists the approved images and the
  processor architecture.
- `fortis sandbox` inspects and manages jobs, and the host's page
  `/sandbox` shows limits and totals. The broker and gVisor require a
  [separate host installation](docs/sandbox.md#installing). The HTTP
  sandbox service also requires a compatible Node release.

- Manage persistent node environment overrides with `fortis env` or the
  console. A running node restarts to apply a change and restores its
  previous settings if the new settings fail startup.

- The key service, `fortis-keyd`, for the node's post-quantum identity
  (Fortis DID, [docs/fortis-did.md](docs/fortis-did.md)). On its first start
  it creates a `did:fortis:pq2` identity with ML-DSA-87, SQIsign-V and
  secp256k1 keys, and serves labelled signatures to the node over a Unix
  socket without ever showing it a key. Every signature carries the key
  service's stamp and is written to a hash-chained signing log first, so
  other nodes can check signatures against the log and prove a cloned
  machine. It comes with a C++23 client library
  for the node, and the ML-DSA-87 and SQIsign-V reference code, copied
  unchanged and checked against NIST's and the SQIsign team's known answers.
  Node OS images include the key service, and the orchestrator starts it
  and displays the host identity.
- Automatic updates of the node. A host that is given a release store
  (`FORTIS_NATIVE_RELEASE_STORE`) finds, downloads, verifies and installs
  the newest node release it can run by itself: on first start, before the
  release in its image, and afterwards at a regular check. Before an install
  it waits a random time, so hosts do not all restart together. A release
  that fails to install is rolled back and recorded so it is skipped on
  later checks. The default store is `github:FortisNet/node` on the
  `stable` channel.
- `/node.json`, and a "Node" entry on the first page and the health page:
  which release runs, what this Node OS can run, and what the host is doing
  about newer releases (looking, waiting with a countdown, downloading,
  verifying, installing, or which release it skipped and why).
- Compatibility by host interface number. A node release may name the host
  interface it needs (`host_interface=N` in its manifest); an orchestrator
  refuses a release outside the range it offers, and stays on the newest
  release it can run.
- Release list format 2: lists now expire, name their channel and carry the
  host interface of every release. Format 1 lists are still accepted.
- Release channels: `FORTIS_NATIVE_CHANNEL` is `stable` (the default) or
  `edge`. Having exactly these two is provisional and expected to change.
- A second store layout, `flat:https://host/prefix`, and its short form
  `github:OWNER/REPO`, so the downloads of GitHub releases can be a release
  store. Redirects to another HTTPS address are followed, as GitHub needs.
- Settings: `FORTIS_NATIVE_AUTO_UPDATE` (default 1),
  `FORTIS_NATIVE_UPDATE_CHECK_SECONDS` (default 3600) and
  `FORTIS_NATIVE_UPDATE_DELAY_SECONDS` (default 300).
- `tools/publish_release.py` writes format 2 lists and the flat layout:
  `--channel`, `--expires-days`, `--layout` and `--format`.

### Changed

- Release images install exact package versions from the [signed APK
  snapshot](docs/sources.md#signed-apk-repository) at
  `packages.fortisnet.io`. The build verifies both index digests and
  installs the architecture's locked packages with networking disabled.
  The image records its snapshot URL and index digest.
- The x86_64 disk boots a [source-built Linux kernel](docs/kernel.md)
  through the packaged Limine firmware. It mounts ext4 by GPT PARTUUID with
  built-in drivers, without an initramfs or loadable modules. CI compares
  two kernel builds and boots the release disk through BIOS and UEFI on
  virtio block, virtio SCSI, and NVMe.
- The smallest memory limit of a sandbox job under gVisor is 128 MiB, down
  from 256 MiB.
- The sandbox deletes the oldest finished jobs beyond `retainJobs` (64).
  Before, a host refused every job after its 128th.

- On a host that updates itself, the health check "Releases" no longer
  reports the host as waiting when the store has not answered: an
  unreachable store is said, but does not make a host unhealthy. Without
  automatic updates the check is as before.
- `fortis releases` marks releases this Node OS cannot run, and
  `fortis fetch` refuses them before downloading.
- A release store's address may no longer hold a user name, a password or a
  query: the address is shown on the host's pages.

### Fixed

- The source-built BusyBox packages for both architectures include the
  CVE-2025-60876 fix for malformed HTTP request targets in `wget`.
- A request to stop the supervisor that arrived while it was installing a
  release was forgotten once the install had been undone; the supervisor
  kept running until it was asked again.

## [0.1.0] - 2026-11-26

The first numbered release.

### Added

- Three images from one build: a disk image for x86-64 virtual machines and
  container images for x86-64 and ARM64, also at `ghcr.io/fortisnet/node-os`.
- First start with nobody logging in: the host finds its public address,
  obtains a certificate from Let's Encrypt, installs the signed node release
  inside the image and serves it over HTTPS.
- The orchestrator: installs, updates, watches and recovers the node; undoes
  an update that does not hold; backs up the database before every update.
- A status page on port 80 from the first second, and `/health` and
  `/health.json` for people and for monitoring.
- Node releases signed on GitHub behind a reviewer's approval, and pinned in
  the repository by hash.
- For every download: checksums, signed build provenance, a cosign signature
  and a list of the software inside (SPDX).
- The exact version of every Alpine package in the images is pinned.
- The image build installs the security fixes Alpine has published since
  its base image was made (the kernel and bootloader excepted).

### Known limits

- The node inside runs in development mode.
- Container images run without `--privileged` but still hold `SYS_ADMIN`.
- The orchestrator and the Alpine base are updated only by a new image.
- The status page is plain HTTP until the certificate is issued.
- The disk image has been started in an emulator, not yet on a real cloud.

[0.2.0]: https://github.com/FortisNet/node-os/releases/tag/v0.2.0
[0.1.0]: https://github.com/FortisNet/node-os/releases/tag/v0.1.0
