# What runs in FortisNet Node OS

Node OS gives a FortisNet node a place to run, a network endpoint, durable
storage, and a way for an operator to recover it. Alpine supplies the operating
system used by the host. FortisNet supplies the controller, identity service,
firewall policy, and one signed release of the node.

The x86_64 disk boots Linux from the source manifest. Its built-in drivers
let it mount the GPT root partition directly. Exact installed package names
and sizes are in each build's package inventory.
[Base package reasons](image/packages.why) ·
[Host package reasons](image/packages.host.why) ·
[x86_64 differences](image/packages.x86_64.why) ·
[aarch64 differences](image/packages.aarch64.why)

- [Image formats and startup](#image-formats-and-startup)
- [Boot and the kernel](#boot-and-the-kernel)
- [Base userspace and trust](#base-userspace-and-trust)
- [Cloud provisioning, networking and storage](#cloud-provisioning-networking-and-storage)
- [The component boundary with cloud providers](#the-component-boundary-with-cloud-providers)
- [Firewall and operator access](#firewall-and-operator-access)
- [The FortisNet programs](#the-fortisnet-programs)
- [What the build takes from upstream](#what-the-build-takes-from-upstream)

## Image formats and startup

| Artifact | Entry point | Services and hardware |
| --- | --- | --- |
| x86_64 QCOW2 disk | The VM firmware loads Limine. Linux mounts the root filesystem and starts the Alpine userspace. | The guest has its own kernel, virtual hardware, clock service, system firewall, SSH server and cloud bootstrap. |
| x86_64 or aarch64 container image | The outer runtime executes `container-start.sh`. It prepares the cgroup setup and runs the controller's first-boot action and supervise loop. | The outer host provides the kernel, network setup, clock, port exposure, and persistent volume. The container entry point skips the OpenRC VM startup sequence. |
| Boot-check disk | The base boots with a diagnostic OpenRC service. | Used to investigate an Alpine base on a new provider. Its console report covers first boot, devices, networking, SSH, and a test container. The release disk is qualified separately. |
| Development image | The local development builder starts from the published Node OS container and overlays the locally compiled controller and key service. | Exercises the current checkout with the published image's bundled node. An independent sandbox test image exercises optional sandbox components. |

The two release packaging formats share the same userspace layout for each
architecture. The container tar excludes `/boot` and `/lib/modules`.
Package database records can still refer to boot packages inherited during
assembly. The programs that run in a container use the surrounding Linux
kernel. An ARM container on a cloud does not imply an ARM VM disk release.
[Image formats](docs/images.md) · [Container entry point](image/files/container-start.sh) ·
[Image assembler](image/build-image.sh) · [Boot-check builder](image/build-bootcheck-image.sh) ·
[Development image builder](image/build-dev-image.sh) ·
[Sandbox test image](sandbox/tests/Dockerfile.sandbox)

On a VM, the handoff looks like this.

```text
VM firmware
  -> Limine -> Linux -> ext4 root by PARTUUID -> Alpine / OpenRC
     -> device discovery, local mounts and cgroup setup
     -> firewall, cloud provisioning, network and time
     -> fortis-native -> native-controller
        -> identity service
        -> crun -> keeper-managed node or status page
```

OpenRC orders services by their dependencies. The controller requires
networking, local mounts and cgroups, and is ordered after the firewall,
clock and final cloud provisioning services when present. Its start hook
passes provider user data beginning with `#fortis-settings` to the controller's
own first-boot setup. [Controller service](image/files/fortis-native.openrc) ·
[First boot](docs/first-boot.md)

## Boot and the kernel

| Component | Why it is here and what uses it |
| --- | --- |
| **GPT and the EFI System Partition** | The disk has an ext4 root, a FAT EFI System Partition and a BIOS boot partition. The EFI partition contains Limine's configuration and Linux. In the running guest, it is mounted at `/boot`. The assembler reads the root partition's GPT UUID and puts it in both the kernel command line and `/etc/fstab`. That identity survives a change in the disk's Linux device name across virtual controllers. |
| **Limine** | The two x86 packages, `limine-bios` and `limine-efi-x86_64`, supply the boot paths for BIOS and UEFI. Limine reads its configuration, loads the kernel and passes the command line. The aarch64 base contains the ARM EFI package during assembly. |
| **Source-built Linux** | Linux 6.18.66 schedules processes, manages memory and filesystems, and drives virtual disks, NICs and consoles. Built-in GPT, storage and ext4 support lets it mount root before starting Alpine and OpenRC. The same kernel provides namespaces, cgroups and seccomp for crun, and netfilter and WireGuard for the host network. |
| **Alpine boot support for diagnostic builds** | The independent boot-check disk uses the Alpine `linux-virt` package and its initramfs. That path uses `mkinitfs` to prepare early userspace, `kmod` to load drivers, and the Alpine Limine updater tools to maintain the bootloader. The x86_64 release filesystem uses direct boot with these packages removed. |
| **Disk tools** | `dosfstools` maintains FAT. The NVMe user tools use `json-c` and expose disk information for applicable provider profiles. The x86 first-boot service resolves the mounted root in sysfs, uses sfdisk and partx to extend the partition, then uses resize2fs to expand ext4. Cloud provisioning continues through Tiny Cloud. |

A provider can expose the root disk as VirtIO block, SCSI, NVMe, Hyper-V
storage or another device. The corresponding kernel driver must be usable
when the root filesystem is mounted. The same applies to the management
console and the first network interface. Linux can boot and still leave an
operator locked out if the Ethernet driver or metadata path is unavailable.
The [cloud requirements matrix](CLOUD_PROVIDERS_REQUIREMENTS.md) records
the supported device candidates and the evidence required before any drivers
are removed.

## Base userspace and trust

| Component | Why it is here and what uses it |
| --- | --- |
| **Alpine base and configuration** | `alpine-base` depends on the minimal Alpine userspace. `alpine-baselayout` and its data package define standard paths and defaults. `alpine-conf` supplies Alpine setup scripts used in provisioning. `alpine-release` identifies the Alpine release. |
| **musl** | Provides the C runtime and interfaces used by Alpine binaries, including memory, threads, sockets and the dynamic loader. `musl-utils` adds supporting utilities. The FortisNet release toolchain separately links its own static executables. Replacing userspace musl later affects the Alpine programs that load it. |
| **BusyBox** | Supplies `/bin/sh` and small system commands used by service scripts, boot, and diagnostics. `busybox-binsh` selects the shell. `busybox-suid` supplies the few applets packaged with elevated entry points. `busybox-openrc` provides integration for system services such as logging and the console. |
| **Device management** | BusyBox `mdev`, its OpenRC service and `mdev-conf` handle device-node setup and rules. Linux detects the virtual hardware. Device management gives userspace the device paths it needs for storage, console and system setup. |
| **OpenRC** | Starts, orders and supervises services on the disk. It brings up cgroups before the controller and sets up local mounts and network services. `openrc-user` is the companion package from Alpine. |
| **Support libraries** | `libcap2` handles Linux capabilities for services including OpenRC and the clock. `libeconf` supports util-linux configuration. `libncursesw` is used by the packaged disk tools and `ncurses-terminfo-base` supplies terminal definitions used by consoles and SSH. `libseccomp` is used by the clock service and gives `crun` the machinery to install the node's system call filter. |
| **Alpine package management** | `apk-tools`, `libapk` and `alpine-keys` install packages and authenticate Alpine repositories. Image assembly uses them on the mounted filesystem with package scripts disabled. Node application updates use the controller's signed release flow. |
| **Certificates, TLS and compression** | `ca-certificates-bundle` supplies public CA roots for outbound HTTPS. `ssl_client` supports HTTPS in Alpine's download tools. `libcrypto3` and `libssl3` supply OpenSSL functionality to Alpine programs. `zlib` supports clients including apk and OpenSSH. The controller's own TLS and crypto use Mbed TLS. The FortisNet release public key has a separate job. It authenticates node release manifests. |

The base image prunes Alpine's outbound OpenSSH client, the separate SFTP
server package, and unused timezone and GPT tools with their former
dependencies. The SSH server uses its internal SFTP implementation where
configured. System time uses UTC. The image uses `sfdisk` and `partx` for
partition handling. [Package removal list](image/packages.remove) ·
[Alpine package inventory](image/packages.why)

## Cloud provisioning, networking and storage

| Component | Why it is here and what uses it |
| --- | --- |
| **tiny-cloud** | Detects the environment and reads the selected metadata service or seed. On a new machine its OpenRC stages set up hostname, networking, the operator's authorized SSH key and disk growth. User data intended for Node OS can supply settings consumed by the controller. `yx` and its YAML library support reading provisioning data. |
| **dhcpcd, ifupdown-ng and bridge utilities** | DHCP supplies addresses and routes where the provider offers them. The interface configuration and service scripts apply the guest's network settings. Bridge tooling serves the Alpine networking stack. The provider determines which virtual NIC the kernel first has to drive. |
| **chrony** | Synchronizes the guest's clock, which is needed for certificate validity and time-sensitive checks. The package set includes its common files and OpenRC service. The virtual clock is supplied by the hypervisor, while the source of synchronization depends on the guest's configuration. Container runs use the host clock. |
| **e2fsprogs and e2fsprogs-extra** | Check and maintain ext filesystems and let provisioning grow ext4 to fill a larger root partition. `e2fsprogs-libs` and `libcom_err` are supporting libraries. The optional sandbox also needs ext4 tooling for a bounded job work disk. |
| **sfdisk and partx** | Extend the root partition when the provider supplies a larger virtual disk and tell Linux about the resulting partition geometry. `libfdisk`, `libsmartcols`, `libblkid` and `libuuid` are the related partition, display and identification libraries. |
| **nvme-cli** | Provides NVMe device tools for cloud storage exposed as NVMe. The kernel's NVMe driver is what makes that disk usable. `libnvme` and `libnvmemi` support the userspace tooling. |
| **mount and libmount** | Mount the partitions and filesystems the system prepares. Kernel support determines which filesystems and devices can be mounted. OpenRC uses local mounts as a dependency for the controller. |

Provisioning has two stages. First, the guest obtains provider settings and
configures the machine. Then `native-controller first-boot` establishes the
FortisNet state and writes `/etc/fortis/orchestrator.conf` and
`/etc/fortis/node.env`. It determines the advertised address from the
configuration or network and starts the normal service. If networking fails
before the metadata service is reachable, key installation and FortisNet
startup can both be affected. [First-boot guide](docs/first-boot.md)

## The component boundary with cloud providers

The provider selects the virtual hardware, offers a way to import or install
the disk, and supplies first-boot data. Linux drives the virtual hardware.
Limine loads Linux in the chosen firmware mode. Tiny Cloud handles the
provider's bootstrap data. Once the guest is configured, the controller,
firewall, identity service and node use ordinary Linux interfaces.

| Environment | Where the choice affects the operating system |
| --- | --- |
| AWS | Nitro needs ENA and NVMe. Older eligible Xen profiles use other drivers. The bootstrap path must obtain keys from EC2 metadata under the selected IMDS settings. |
| Azure | The VHD and declared VM generation determine the firmware path. Hyper-V storage and networking provide the initial devices. Remote NVMe and accelerated networking are separate configurations. Azure provisioning and time synchronization need profile-level checks. |
| DigitalOcean | The documented custom-image path uses BIOS. Guest networking and DigitalOcean's key and metadata delivery need an end-to-end test with Tiny Cloud. |
| Google Cloud | The raw-disk archive and guest image flags govern import and launch. gVNIC and NVMe matter for newer families. Metadata SSH keys and OS Login depend on different guest integration. |
| Hetzner Cloud | The Rescue or custom ISO path determines installation. The guest needs VirtIO storage and networking and must configure the correct gateway. |
| Oracle Cloud | Import mode determines virtual devices. Paravirtualized and emulated profiles need separate qualification. OCI metadata carries the SSH key and optional user data. |
| OpenStack | The deployment operator selects the hypervisor, firmware, disk and NIC models. The guest needs the correct metadata service or config drive support. |
| Scaleway | Snapshot import and local boot are separate from guest startup. The guest needs the controller used by the selected root volume, the network device and the Scaleway metadata path. |
| Incus | VM image packaging and UEFI settings determine startup. An agentless VM needs a verified seed or config disk path. The Incus metadata socket is another path when available. |
| NoCloud | A separate labeled seed supplies first-boot data. In QEMU, vary the firmware and storage bus to exercise the common boot paths independently of a cloud account. |

These are integration points to verify, with machine profiles and provider
sources in the [cloud requirements matrix](CLOUD_PROVIDERS_REQUIREMENTS.md).
For a running candidate, the [cloud boot check](tools/check-cloud-boot.py)
compares the identity seen through SSH with the HTTPS response and verifies
identity and version across a reboot.

## Firewall and operator access

| Component | Why it is here and what uses it |
| --- | --- |
| **OpenSSH server** | Gives the operator an encrypted management session on a VM. The server uses its common configuration and OpenRC service package. `openssh-keygen` generates host keys. Tiny Cloud installs the operator's authorization key. Node OS policy requires public-key login and disables root login. |
| **doas and fortis** | `doas` grants the operator the configured administrative commands. `fortis` invokes the controller in one-off modes for status, update, recovery, backup and related operations. Container operators use the outer runtime to execute it and read logs. |
| **nftables** | Loads the built-in firewall policy early on the VM. The base policy admits SSH on TCP 22, bootstrap HTTP on TCP 80 and the node on TCP 443. The kernel's netfilter subsystem enforces these rules. Cloud network firewalls still govern which packets reach the machine. |
| **Firewall user-space libraries** | `libnftnl` encodes nftables requests. `libmnl` handles Netlink transport to the kernel. `jansson`, `gmp` and `readline` support the packaged nftables program. The `nftables-openrc` service loads policy at boot. |
| **WireGuard** | The optional HTTPS tunnel uses the kernel's WireGuard interface and the `wg` tool from `wireguard-tools-wg`. The controller manages the tunnel and its policy when configured. The provider sees the configured UDP ingress, while nftables governs what the guest accepts through the tunnel. |

A provider ingress rule, the guest firewall and the process listening on a
socket are three separate checks. The node's internal health port is kept
off public ingress. In the Docker packaging the outer host and published
ports supply the usual ingress policy. [Firewall policy](docs/firewall.md) ·
[WireGuard](docs/wireguard.md) · [SSH policy](image/files/sshd-fortis.conf) ·
[Access and logs](docs/operating.md)

## The FortisNet programs

| Component | Why it is here and what uses it |
| --- | --- |
| **`native-controller`** | Lays out a new host, verifies and stages releases, supervises services, manages TLS and publishes health. OpenRC starts it on the VM and the container entry point starts it in Docker. The controller's workers and keeper are modes of the same program. |
| **`crun`** | Starts the node and the controller's containerized helpers from OCI runtime settings. Uses the kernel's namespaces, mount controls and cgroup controllers. The node runs as an unprivileged user with capability, process, memory and system-call limits. This path runs the node directly through an OCI runtime. |
| **Keeper and page server** | The keeper owns the listening sockets and starts the node under `crun`. The page server answers while the node is preparing or unavailable. The controller uses the download and certificate workers to obtain releases and certificates. |
| **Bundled `fortis-node`** | The application clients contact. The image carries it with a signed manifest under `/usr/share/fortis/node-release/`. The controller checks the signature and binary hash and starts a compatible release. With a release store configured, it can stage a later version and roll back a failed update. |
| **`fortis-keyd`** | Runs under a dedicated service identity, UID/GID 10005. Keeps Fortis identity keys and signing records in its private persistent store. A compatible node requests signatures over a Unix socket. This keeps private key handling in the key service. |
| **Mbed TLS and bundled cryptography** | Mbed TLS provides TLS and cryptographic operations in the FortisNet static build. ML-DSA and SQIsign reference code support the identity service. These source inputs are tracked separately from Alpine packages and the runtime CA root bundle. |
| **`fortis-sandbox` and gVisor** | Optional host installation and development support for running untrusted agent jobs. The broker admits jobs under operator limits, managers prepare and run them, and the supervisor reaps overdue jobs. gVisor `runsc` uses `systrap`, so the guest needs Linux process and isolation features without a guest KVM device. Job storage can use loop-backed ext4 and tmpfs, and jobs have no external network. The three standard release images do not install this runtime. |

Keep `/var/lib/fortis` across restarts and upgrades. It holds machine state,
node data and identity material, with separate ownership for the services
that need them. On a VM it is on the guest's filesystem. In Docker it is a
persistent volume at the same path. Per-image identity and provenance are
recorded in `/etc/fortis-image`. Per-machine identity is generated after
installation. [Controller architecture](docs/development.md#how-the-orchestrator-runs) ·
[Identity service](docs/fortis-did.md) · [Sandbox architecture](docs/sandbox.md) ·
[Automatic rollback](docs/automatic-rollback.md) · [Backup and restore](docs/backup.md)

## What the build takes from upstream

The assembler verifies and opens a pinned Alpine base disk. It updates the
userspace package set from Alpine, verifies the signed node release, installs
the FortisNet files, and writes the VM and container artifacts. The x86_64
disk keeps the Limine binaries from the pinned base and replaces the
Alpine boot files with the source-built kernel. It records the kernel
release, its source and config hashes, and the GPT root UUID in
`/etc/fortis-image`. Assembly runs without guest package scripts.

The Phase 3 build recipes stage candidates for musl, BusyBox, crun,
nftables and its libraries, WireGuard tools, e2fsprogs, OpenSSH and
Limine. The BusyBox candidate includes a fix for CVE-2025-60876.
The recipes build from pinned inputs in offline containers. The
release image still uses Alpine APKs for these components while
signed package installation is pending. See the
[source builds and provenance](docs/sources.md#phase-3-userspace-candidates).

The source manifest records the authenticated Linux 6.18.66 archive
and the userspace inputs. The gVisor runtime and Mbed TLS pins
stay with their existing build inputs. Source preparation and the offline
verification gate are separate from image deployment. The roadmap describes
when source builds will substitute for Alpine packages and what is still
needed to reproduce the full image. [Sources and pinning](docs/sources.md) ·
[Image build](image/build-image.sh) · [Roadmap](docs/next-steps.md)
