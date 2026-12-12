# How FortisNet Node OS works

Node OS is the Linux host for a FortisNet Node. It boots the machine, prepares
its network and storage, verifies releases, and runs the Node in an isolated
worker. The Node serves the application APIs. The host owns the boot process,
machine configuration, process supervision, and recovery.

This guide describes the Fortis-owned path used by the `fortis-provision`
VM and its related image profiles. It starts from an empty root filesystem
assembled from signed inputs. Fortis supplies the base layout, PID 1, and
first-boot provisioning. Neither OpenRC nor Tiny Cloud is installed on this
path. The current published snapshot still includes Alpine-built runtime packages.
The [source-built runtime transition](#transition-to-a-source-built-runtime)
tracks each qualification and the production cutover.

## Artifacts and profiles

| Artifact or profile | What boots | How state is kept |
| --- | --- | --- |
| Default x86-64 `fortis-provision` QCOW2 | Limine, the Fortis Linux build, and `fortis-init` | State is on the root disk under `/var/lib/fortis`. This profile carries APK tooling. |
| x86-64 `state-volume` QCOW2 | The same boot and first-boot stack | A separate ext4 block device labelled `fortis-state` holds `/var/lib/fortis`. |
| x86-64 `no-apk` and `no-apk-busybox` QCOW2 | The state-volume VM with whole-image maintenance. The reduced profile selects a distinct signed BusyBox revision. | The same state device moves between compatible root images. |
| x86-64 and ARM64 OCI containers | The host runtime launches `container-start.sh`. The enclosing Linux host supplies the kernel, clock and network. | Attach a persistent volume at `/var/lib/fortis`. Container artifacts from the no-APK profiles use whole-image maintenance and standard BusyBox. |

The builder supports the intermediate direct VM profiles for diagnostics.
Use a previously tested release image for rollback. See the [image build
entry points](docs/direct-image-build.md#entry-points-and-inputs) and
[release formats](docs/images.md).

## From source inputs to an installed root

1. **Pin and build the inputs.** [`image/sources.json`](image/sources.json)
   records upstream inputs and checksums. The build uses upstream Linux,
   musl, Limine, OpenSSH, `crun`, BusyBox, e2fsprogs, nftables, and WireGuard
   tooling. Fortis build recipes configure and package these programs.
   Other libraries and tools are pulled into the snapshot as exact
   vendor APKs. The architecture locks record installed versions and the
   vendor locks record original package URLs and digests.
2. **Sign and stage an immutable package snapshot.** The offline packaging
   workflow verifies vendor packages with the scoped vendor keys, verifies
   Fortis-built packages with the Fortis APK key, and signs the indexes.
   FortisNet/packages serves the immutable architecture directories.
   [`image/apk-snapshot.conf`](image/apk-snapshot.conf) pins the URL and
   index hash for each architecture. The build stages only the packages
   needed by its lock. [Snapshot design](docs/sources.md#signed-apk-repository)
3. **Install into an empty filesystem.** [`install-signed-root.sh`](image/install-signed-root.sh)
   verifies the signed repository index and the actual package bytes and
   runs the installer with networking and package scripts disabled. It
   compares the installed names and versions to the lock. APK is the
   build-time input format for every profile, including the ones that omit
   the executable, libraries and keys from the finished host.
4. **Lay out and configure the host.** [`prepare-fortis-layout.sh`](image/prepare-fortis-layout.sh)
   supplies the accounts, directories, standard links, host defaults and
   Fortis `os-release`. [`prepare-image-root.sh`](image/prepare-image-root.sh)
   creates the service users and the operator account, locks passwords,
   and repairs ownership and permissions. BusyBox applet links are
   generated after installation so package-owned paths take precedence.
   The operator username is still `alpine`, a compatibility name carried
   by Fortis account and provisioning files.
5. **Install Fortis programs and policy.** The builder installs the static
   controller, key service, service entry scripts and `fortis` command
   under `/usr/libexec/fortis` and `/usr/sbin`. It adds the SSH policy and
   the nftables rules. It installs the bundled Node plus its manifest and
   signature under `/usr/share/fortis/node-release`, and adds the public
   key that the controller will use to verify Node releases.
6. **Export the artifacts.** A direct container root is imported with an
   entry point, volume declaration and port metadata. The VM root is
   packaged as a GPT disk with Limine and the Fortis kernel. Each direct
   build emits package and source inventories, and CI produces SBOMs.
   `/etc/fortis-image` records the commit, image profile metadata, package
   index digest and bundled program hashes. [Assembler](image/build-image.sh)

Run the assembler from the Node OS checkout with Docker available and with
verified inputs for both architectures.

```sh
./image/fetch-node-release.sh dist/node-release
./image/build-image.sh dist/node-release image/release-public.pem dist/orchestrator
```

`dist/orchestrator` stands for the directory containing the hardened
controller and key-service release files and manifests, in `x86_64/` and
`aarch64/` subdirectories. Use the separate build and verification
instructions to obtain that input. The default artifacts land under
`dist/image/`. [Local build instructions](docs/development.md#building-the-images)

### Trust boundaries

| Item | How it is authenticated | What it authorizes |
| --- | --- | --- |
| APK snapshot | Pinned index digest, Fortis APK public key, package signatures, and exact inventory | Which userspace bytes go into the root. The scoped vendor keys authenticate the inherited APKs specified by the signed inventory. |
| Node executable | Pinned manifest hash at build time, release-key signature, executable SHA-256 and architecture check | Which bundled or later Node binary the controller may run. |
| Node OS image | Signed checksum list and build provenance in the OS release pipeline | Which complete QCOW2, container, or other artifact an operator installs. |
| Network and machine identity | Public CA trust for Internet TLS, the VM's SSH host keys, and the private Fortis keys held by `fortis-keyd` | Distinct identities for public endpoints, operator login and the Fortis Node. |

The source snapshot can be checked locally through a private mirror without
the signing key. Keep the package signing key offline. CI promotion and
Node application publishing have distinct workflows. See [release verification](docs/releasing.md#checking-a-download)
and [key ownership](docs/release-signing.md).

## VM boot and provisioning

```mermaid
flowchart TD
    firmware["BIOS or UEFI"] --> limine["Limine"]
    limine --> kernel["Fortis Linux mounts ext4 by PARTUUID"]
    kernel --> init["fortis-init, PID 1"]
    init --> setup["vm-start prepares devices, filesystems, firewall and provisioning"]
    setup --> first["native-controller first-boot"]
    first --> services["SSH, chrony and the Node OS controller"]
    services --> runtime["Keeper and crun"]
    services --> keys["fortis-keyd"]
    setup --> sandbox["Optional sandbox supervisor and broker"]
    runtime --> node["Node worker"]
    node --> keys
    node --> sandbox
```

### Firmware, kernel and filesystems

[`create-disk.sh`](image/kernel/create-disk.sh) makes a GPT disk with a
small BIOS boot partition, a FAT EFI System Partition, and an ext4 root
partition at the end of the disk. It verifies the geometry, stages BIOS
and UEFI files from Limine, and writes the root image before converting
the disk to QCOW2. [`prepare-vm-root.sh`](image/kernel/prepare-vm-root.sh)
uses the same root `PARTUUID` in Limine's kernel command line and
`/etc/fstab`. The EFI filesystem is mounted at `/boot`.

The pinned kernel has the boot storage drivers, GPT parser and ext4 built
in. It can mount the root directly on VirtIO block, VirtIO SCSI or NVMe in
the test matrix. The boot path uses neither a loadable module for the root
device nor a separate initramfs. The kernel then executes
`/usr/libexec/fortis/fortis-init` as PID 1. See [kernel build and drivers](docs/kernel.md).

### PID 1 and the one-shot host setup

[`fortis-init`](image/kernel/fortis-init.cpp) reaps processes, keeps
serial and VGA login prompts available, and starts the one-shot
[`vm-start.sh`](image/files/vm-start.sh). That script mounts proc, sysfs,
devpts, tmpfs and cgroup v2, makes the root writable, and runs BusyBox
`mdev` to populate device entries. It loads nftables before bringing up
the external interface. [`grow-root.sh`](image/files/grow-root.sh)
uses sysfs to identify the real root device, expands its GPT partition
when the virtual disk has room, and grows ext4. The script mounts
`/boot` and attaches the state volume when the profile requires it.

PID 1 starts the foreground log daemon when mounts are ready.
SSH, the clock service and the controller start after the one-shot setup
succeeds. PID 1 reaps and restarts those services. On reboot or ACPI
power-off, it signals the services, gives them time to exit, syncs data,
unmounts the state volume and `/boot`, and remounts root read-only before
asking Linux to shut down.

### Provider setup and the first controller start

[`vm-provision.sh`](image/files/vm-provision.sh) selects the uplink and
runs `dhcpcd` before reading first-boot metadata. DigitalOcean uses its
link-local metadata endpoint and defaults to `eth0` when it is present.
The NoCloud profile reads the `CIDATA` seed through a read-only mount.
An operator can specify the uplink in `/etc/fortis/uplink`. An ambiguous
multi-NIC NoCloud machine needs that setting.

[`fortis-provision`](image/kernel/fortis-provision.cpp) decodes bounded
metadata into a private staging directory. It validates hostname and
authorized public keys. The setup script installs them and accepts
user data as Fortis settings only when it begins with
`#fortis-settings`. First-boot writes have a completion marker under
`/var/lib/cloud` on the VM root. Reboots still bring up the network and
retain the hostname and keys. OpenSSH generates per-machine host keys.
The console logs the ED25519 fingerprint for initial access.

The VM then runs `native-controller /etc/fortis/orchestrator.conf first-boot`.
It prepares the state directories and writes `/etc/fortis/node.env` and
`/etc/fortis/orchestrator.conf`. It writes the latter last so an interrupted
setup can be retried. Hostname, SSH, firewall, persistent storage and
controller setup therefore have distinct places to diagnose.
[First-boot implementation](orchestrator/first_boot.cpp) · [Provider qualification](CLOUD_PROVIDERS_REQUIREMENTS.md)

### Container startup

[`container-start.sh`](image/files/container-start.sh) uses the enclosing
runtime's Linux kernel. It tries to move the container's processes into a
child cgroup and delegate cgroup v2 controllers to the worker groups.
It records eligible `FORTIS_*` environment settings for a fresh container,
runs the same controller first-boot action, then execs the supervisor.
The container has no guest disk bootloader, DHCP bootstrap service or SSH
daemon. Use the enclosing runtime for port mappings, host time, logs and
the data volume. The [container deployment guide](docs/images.md) lists the
privileges needed by the nested OCI runtime.

## The running host

| Component | Connection to the rest of the system |
| --- | --- |
| `native-controller` | The long-lived host supervisor. It lays out configuration, installs signed Node releases, renews certificates, publishes health and recovery reports, and runs the keeper and key service. The start scripts use `exec` so the runtime or PID 1 can supervise the real controller. |
| Keeper and `crun` | The keeper owns the listening sockets and launches OCI bundles using `crun`. The Node worker runs as UID/GID 10001 with a read-only container root, explicit mounts, no capabilities, `noNewPrivileges`, a system-call filter and cgroup limits. It gets selected inherited listeners and a writable database mount. |
| Node application | The application executable handles normal public HTTPS. Its database is mounted at `/data` in the worker. It consumes the configured health, certificate, identity and optional tunnel or sandbox interfaces, and it cannot update the host image by installing packages. |
| `fortis-keyd` | Runs as UID/GID 10005 and keeps the machine's Fortis identity under `/var/lib/fortis/keys`. The worker sends signing requests through a Unix socket under `/run/fortis-keys`. The private key store stays outside the worker. |
| ACME and release-download workers | Use separate unprivileged identities and outbound HTTPS. The controller verifies release manifests and downloaded bytes. ACME uses HTTP-01 on port 80 when configured. The controller manages certificate generations across starts and renewal. |
| TLS and identity libraries | The controller uses Mbed TLS for outbound HTTPS and OpenSSL for the maintenance HTTPS listener. The identity service uses pinned ML-DSA and SQIsign code. Host packages can also depend on shared OpenSSL libraries delivered in the root. |
| Status page and HTTPS maintenance responder | The keeper can hand listeners to these helpers while the Node starts, updates or recovers. The HTTPS responder may serve a narrowly eligible cached public response within its original three-second lifetime. The page and health reports show what is currently serving. |
| OpenSSH, doas and console | SSH provides VM operator access using the first-boot key and generated host key. `doas` allows the operator to invoke `fortis` and recovery commands. Serial and VGA consoles remain available for diagnostics even before the Node starts. |
| nftables and WireGuard | nftables applies the guest's policy with Linux netfilter. WireGuard is optional. The controller uses the kernel WireGuard interface, `wg`, the host's `/sbin/ip` helper and firewall rules when tunnel support is enabled. The cloud firewall or outer container remains a separate network boundary. |
| musl, BusyBox and support libraries | musl is the runtime ABI for dynamic host programs. BusyBox supplies the shell, device setup, logging and recovery applets. OpenSSL, CA certificates, compression libraries, seccomp, Netlink and filesystem utilities supply specific host functions. The package inventory states the origin of each installed package. |

[Controller and keeper code](orchestrator) · [Identity protocol](docs/fortis-did.md) ·
[HTTPS policy](docs/https-policy.md) · [Maintenance responder](docs/maintenance-cache.md) ·
[Firewall](docs/firewall.md) · [WireGuard](docs/wireguard.md)

### Optional agent sandbox

The sandbox is an opt-in host add-on. Install the verified `fortis-sandbox`
binary, the packaged gVisor runtime, approved workload roots, reserved
subordinate UIDs/GIDs, and a private sandbox policy. The standard image
does not include the gVisor payload or workload roots.

On a Fortis-init VM, `/etc/fortis/sandbox.enabled` selects the two sandbox
services. At boot, [`vm-sandbox.sh`](image/files/vm-sandbox.sh) prepares
the broker directory, application endpoint directory and upload spool.
Fortis init runs the supervisor and broker as separate foreground
services. The supervisor performs runtime and cgroup checks and starts
its watchdog heartbeat. The broker waits for that heartbeat before
serving `/run/fortis-sandbox/node.sock`. The Node configuration must
point the worker to the same control directory and spool.
[Installation and policy](docs/sandbox.md#installing)

The Node determines which application or agent may request a job. The
broker checks the local policy and limits, and a job manager starts
gVisor on the approved image with bounded CPU, memory, disk, output and
time. The job can create an HTTP socket in a small per-job tmpfs when
policy allows it. The Node worker's read-only broker mount receives these
new mounts from the host. The worker uses the socket to proxy requests
after its application-level authorization. The spool is writable by the
Node so it can submit a program to the broker. The broker copies, verifies
and consumes that input. [Job lifecycle and endpoint isolation](docs/sandbox.md#how-a-job-runs)

## State, upgrades and recovery

| Location | Contents and lifetime |
| --- | --- |
| `/etc/fortis` | Host settings, worker environment, first-boot settings and optional sandbox enablement. On a replacement VM root, provision operator access and restore any site-specific configuration separately. |
| `/var/lib/fortis/state` | Verified Node releases, selection and rollback records, quarantine and health reports. |
| `/var/lib/fortis/data/kv`, `/var/lib/fortis/data/backups` | Live Node database and its explicit backup directory under the default layout. |
| `/var/lib/fortis/keys`, `/var/lib/fortis/acme`, `/var/lib/fortis/certificates` | Fortis identity state, certificate account state and published certificate generations in the default layout. |
| `/run` | Ephemeral sockets, OCI runtime state and boot markers. Recreated on boot. |
| `/var/lib/fortis-sandboxes` | Default persistent sandbox job state. Manage this separately when moving the main `fortis-state` volume, or set an explicit sandbox storage policy. |
| `/var/log` or outer runtime logs | Service diagnostics. On Fortis-init VMs, use the serial console plus the controller, provision, SSH, clock and optional sandbox logs. |

- **Node application update.** The controller reads the signed channel and
  enforces architecture, host interface and Node OS version bounds. A
  candidate passes preflight and readiness before observation. Recovery
  starts the previous verified executable on the same database. After an
  accepted release, a crash loop can trigger automatic rollback,
  quarantine and an index skip for the failed artifact. Compatibility
  still requires that the previous binary can handle the candidate's
  database writes. [Node release lifecycle](docs/releases.md) ·
  [Automatic rollback](docs/automatic-rollback.md)
- **Node OS image replacement.** Validate the new image and keep a known
  good replacement root available. For a VM, move the unmounted
  `fortis-state` device between compatible stopped guests. Existing
  single-disk installations can use
  [`migrate-vm-state.sh`](image/migrate-vm-state.sh) on a clean offline
  QCOW2 to create the first state disk. For a container, stop it and
  start the replacement over the same persistent `/var/lib/fortis` volume.
  The recovery drills exercise going back to the old image with that
  volume. [Migration and replacement](docs/direct-image-build.md#state-volume-replacement-and-rollback)
- **Database and identity recovery.** Back up the database separately
  from the host image. A database restore verifies the backup manifest
  and changes the data. Keep independent backups of identity material and
  operator configuration. Protect the state volume throughout recovery.
  [Backup and restore](docs/backup.md) · [Identity recovery](docs/wallet-recovery-plan.md)

## Transition to a source-built runtime

The image builder starts from an empty root and assembles its own VM disk.
The APK-free VM uses Fortis init and provisioning. Debian and Ubuntu host
the build tools. On the build host, APK v3 authenticates and assembles the
offline package inventory. The APK-free runtime carries no package tool or
repository keys.

| Area | Runtime design and qualification |
| --- | --- |
| Source-built packages | GCC, binutils, musl and the runtime libraries build from pinned upstream archives. The BusyBox, OpenSSH, networking and filesystem recipes keep the audited compatibility patches checked into this repository. Each root emits a `*.sources.tsv` inventory. |
| Container | The signed ARM64 runtime candidate installed 27 source-built packages into an empty root. HTTPS, seccomp, restart, replacement and rollback passed with the existing signed Node pin and an independent persistent volume. The same checks apply on a native AMD64 runner. |
| VM | The reduced BusyBox profile keeps shell, device setup, access and diagnostics. WireGuard uses `/sbin/ip`. The VM adds the Fortis Linux kernel, Limine, SSH, DHCP, time, disk tools and firewall. Local qualification covers both firmware modes and three storage buses. |
| Provider | Fortis provisioning handles NoCloud and DigitalOcean. The project-signed source-built VM at `a0aad8b55f46` passed fresh boot, reboot and rollback after writes on DigitalOcean LON1 with a separate ext4 state volume. |
| Production | The published lock still pins the existing packages. The local candidate uses a separate signed inventory. Promote only after both architectures and the VM recovery tests pass, the project signs the new snapshot, and the build pins its index digests. |

New DigitalOcean deployments can attach an initialized `fortis-state`
volume in the Droplet create request. Existing single-disk installations
can use an offline backup to migrate their state. The [rollout guide](docs/state-volume-rollout.md)
covers the initial boot, migration and rollback commands. The DigitalOcean
qualification verified provider SSH key injection, networking, the firewall,
root filesystem growth and public HTTPS health. Rolling back to
`44018c735bde` preserved the Node identity, the running binary digest,
and the checksums of a test write and a database checkpoint on the state
volume. The provider recovery console showed both SSH host fingerprints
after the boot disks were rebuilt.

The Node bundled by this branch is the existing signed `0.0.9`. Node OS
can be built and qualified with that pin. Promoting a new Node executable
is a separate release decision.

## Verification and diagnostics

| Check | Entry point |
| --- | --- |
| Verify source, signed packages and installed package inventory | [Source and snapshot workflow](docs/sources.md) and `image/install-signed-root.sh` |
| Check root growth, provisioning, SSH, health, reboot and ACPI shutdown | [VM boot matrix](docs/direct-image-build.md#verification-handoff) and `image/test-boot.sh` |
| Move a single-disk install onto a state volume and prove rollback | `FORTIS_MIGRATION_SOURCE` with `image/test-vm-replacement.sh` |
| Test HTTPS, container replacement and durable data | `FORTIS_TEST_REPLACEMENT_IMAGE` with `image/test-container.sh` on each architecture |
| Exercise the sandbox runtime and Node protocol | [Sandbox tests](docs/sandbox.md#tests) and the broker/supervisor logs on the configured host |
| Verify provider import and recovery on the exact release disk | [Cloud acceptance checklist](CLOUD_PROVIDERS_REQUIREMENTS.md#acceptance-before-trimming) |
| Verify published OS files and key ownership | [Release and signing guide](docs/releasing.md#checking-a-download) |

For operations, start with `fortis status`, `/etc/fortis-image` and the
boot or container log. Compare kernel and APK index digests to the intended
build before attributing a failure to provisioning, runtime isolation or an
application release. See [operator commands](docs/commands.md).
