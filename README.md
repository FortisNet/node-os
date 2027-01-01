[![FortisNet](assets/fortisnet-lockup-black.svg)](https://fortisnet.io)

> *People and AI agents will work across borders, services and networks.
> They need a shared foundation for identity, resources, value and
> verifiable results. FortisNet is building toward that foundation.*

# FortisNet Node OS

FortisNet Node OS is a Linux kernel based operating system for [FortisNet nodes](https://github.com/FortisNet/node).
Its orchestrator installs, updates and recovers the node. Node OS is
available as an x86-64 virtual machine disk and as container images for
x86-64 and ARM64.

On first boot, the image configures the host, obtains a certificate
when the configured authority can reach it, and verifies and starts the
selected signed Node release. The status page shows progress. The
[first-boot guide](docs/first-boot.md) covers public deployment and local testing.

[![Build](https://github.com/FortisNet/node-os/actions/workflows/build.yml/badge.svg)](https://github.com/FortisNet/node-os/actions/workflows/build.yml)
[![CodeQL](https://github.com/FortisNet/node-os/actions/workflows/codeql.yml/badge.svg)](https://github.com/FortisNet/node-os/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/FortisNet/node-os/badge)](https://scorecard.dev/viewer/?uri=github.com/FortisNet/node-os)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

![FortisNet OS — Operating System Designed for Decentralised AI](assets/social-preview.jpg)

## What you get

One build produces three images from the same sources. Each is named after
the commit it was built from.

| Image | Use it for |
| --- | --- |
| **Disk image**, x86-64 (`.qcow2`) | A new virtual machine on a cloud. The main way to run a node: the machine is dedicated to it |
| **Container image**, x86-64 | A server that already runs Docker, with an Intel or AMD processor |
| **Container image**, ARM64 | A server that already runs Docker, with an ARM processor |

The x86-64 disk boots Linux 6.18.66, built from pinned upstream source.
Limine starts the kernel under BIOS or UEFI. Built-in drivers let Linux
mount the ext4 root partition by its GPT `PARTUUID` without an initramfs
or loadable kernel modules. The container images use the host's kernel.
[Kernel build and boot checks](docs/kernel.md)

Each image includes the **orchestrator**, one signed [FortisNet node release](https://github.com/FortisNet/node/releases),
and the public key used to verify later node releases. On a VM, the
firewall opens TCP ports 22, 80 and 443 by default.

[Image contents](image/README.md) · [What runs in Node OS](OPERATING_SYSTEM.md)

## Quick start

Images are built by this repository's pipeline and published on the
[releases page](https://github.com/FortisNet/node-os/releases): numbered
releases, and **edge**, rebuilt from every commit on `main`. The container
images are also at `ghcr.io/fortisnet/node-os`.
[docs/releasing.md](docs/releasing.md) shows how to check a download. You
can also [build them yourself](#building). To read what happens on first start read [docs/first-boot.md](docs/first-boot.md).

- On a cloud, from the disk image

  1. Upload `fortis-node-os-x86_64-COMMIT.qcow2` as a custom image to a
    provider that supports its first-boot provisioning.
  2. Create a virtual machine from it, with your SSH key.
  3. Open `http://ADDRESS/` to see first-boot progress. When the certificate
    and node are ready, open `https://ADDRESS/`.

  For DigitalOcean, see [Install on a DigitalOcean Droplet](#install-on-a-digitalocean-droplet).

- On a server with Docker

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
  To report a vulnerability, see [SECURITY.md](SECURITY.md).

### Install on a DigitalOcean Droplet

**Check the image filename before importing.** New builds default to
`single-disk`. Choose a QCOW2 containing `-provision-single-no-apk-`
for a Droplet with only a root disk. Back up the node identity and state
before replacing that disk.

Images containing `-provision-state-`, including **v0.9.0**, require a
separate ext4 volume labelled `fortis-state` before SSH or the Node can
start. Never substitute a single-disk image for a detached-state node
without migrating its identity and data.

For a state-volume image, use the [DigitalOcean provisioning
configuration](deploy/digitalocean) for a new Droplet or the
[state-volume rollout runbook](docs/state-volume-rollout.md) for an
existing single-disk node.

Open [Node OS releases](https://github.com/FortisNet/node-os/releases).
Under **Assets**, copy the direct download link for the x86-64
`.qcow2` that matches your storage layout.

1. In the DigitalOcean Control Panel, open **Droplets → Create Droplet**.
   Under **Choose an image**, select **Custom Images → Add Custom Image**.
2. Click **Upload an Image**, choose **Import via URL**, and paste the link
   into **Enter a URL we can pull the image from**. If the upload controls
   open on the **Backups & Snapshots** page, use its **Custom Images** tab.
3. Under **Select Distribution**, choose **Other**. Name the image, choose
   the region where you’ll create the Droplet, and click **Add Custom Image**.
   Wait for the import to finish.
4. Return to **Create Droplet**. Under **Choose an image → Custom Images**,
   select the imported Node OS image. Add your SSH key and create the Droplet.
   Keep TCP ports 80 and 443 reachable for certificate validation and HTTPS.
5. Open `http://PUBLIC_IP/` to see first-boot progress. Once the node is
   ready, open `https://PUBLIC_IP/`.

The Droplet boots directly into FortisNet Node OS. On first boot, Node OS
checks the signed stable channel for the latest compatible FortisNet Node
release. If it differs from the bundled release, Node OS downloads and
verifies it before starting it. The signed release bundled in the image
is available to start if the channel or download is unavailable.
Automatic Node updates are enabled by default. While the node is running,
Node OS checks the channel every ten minutes by default and installs
eligible signed Node updates automatically.
[Automatic updates](docs/releases.md#automatic-updates)

For troubleshooting, `doas fortis console snapshot` shows the distribution
profile DigitalOcean reports under **DO PROFILE**. Several import choices
share the same metadata. See the [console guide](docs/commands.md#the-console-fortis).

[DigitalOcean custom image upload guide](https://docs.digitalocean.com/products/custom-images/how-to/upload/) ·
[Cloud boot checks](docs/first-boot.md#checking-a-disk-image-on-a-test-vm)

## Operating a host commands

Use command `fortis` on a VM or through `docker exec` to check node health, read
logs, manage services and releases, and make backups. Run `fortis`
without arguments to open the interactive console.

- [Common host commands for SSH and Docker](docs/commands.md#operating-a-host)
- [Interactive console](docs/commands.md#the-console-fortis)
- [Full command reference](docs/commands.md#every-command)

### Register a domain for an IP-based node

Point the domain's DNS A record at the node's public IPv4 address. On
DigitalOcean, use the Reserved IP if it is the address the node serves.
Keep TCP port 80 reachable for certificate validation.

After DNS resolves to that address, sign in to the host over SSH and
register the hostname explicitly:

```sh
doas fortis domain add DOMAIN_NAME
```

Use the hostname without a URL scheme or port. Node OS obtains the
certificate and briefly restarts a running node. Open the domain over
HTTPS after the command succeeds. DNS pointing at the node does not
register the domain by itself.

Node OS saves the hostname in persistent host settings. Automatic and
manual Node binary updates preserve the setting, so the hostname stays
registered across those updates.

#### Restore the domain after rebuilding a Droplet

A rebuild from a fresh disk image starts with fresh host settings. If you
kept the Reserved IP, make sure it is assigned to the rebuilt Droplet and
the hostname's DNS A record still points to it. If the address changed,
update the A record and wait for it to resolve to the new address.

Once the node is serving and TCP port 80 is reachable, sign in over SSH
and run:

```sh
doas fortis domain add DOMAIN_NAME
doas fortis domain list
```

The first command registers the hostname and obtains its certificate.
Confirm the second prints the hostname, then open it over HTTPS.

## Fortis DID

On first boot, `fortis-keyd` creates the host's persistent post-quantum
identity. The dashboard and health reports show the public DID, while the
key service keeps the private keys.

- [Where to find the DID](docs/fortis-did.md#136-the-did-on-the-hosts-pages)
- [Signing client design](docs/fortis-did.md#12-using-it-from-the-node-in-c)
- [What ships and what is planned](docs/fortis-did.md#19-status)

## Built in public

Anyone can follow a Node OS change from its public pull request to the
source commit used for a release. GitHub Actions builds and tests the disk
and container images before publication. The published checksums and signed
build provenance let you verify the download and trace it to the workflow
and commit that produced it.

Each image bundles a FortisNet Node release signed in the separate node
repository. A reviewed pin records the expected manifest hash for each
processor architecture. During assembly, the build checks that hash and
the manifest signature, then checks the executable against the manifest
to confirm exactly which node goes into the image.

- [Three ideas you need](docs/releasing.md#three-ideas-you-need) covers hashes,
  signatures and build provenance.
- [From a change to a download](docs/releasing.md#from-a-change-to-a-download)
  follows a pull request through build, testing and publication.
- [How the node release is signed](docs/release-signing.md#3-the-normal-flow-step-by-step)
  covers approval, signing, provenance and the Node OS image pin.
- [Check it yourself](docs/releasing.md#checking-a-download) shows how to
  verify a download and identify what an image contains.

## Building and releasing Node OS

Changes go through pull request review and CI before merging to `main`.
A successful `main` build updates the rolling `edge` release. A signed
version tag publishes the tested artifacts from its commit as a numbered
release.

The bundled FortisNet Node version is selected in a Node OS pull request.
Running hosts receive node releases through the signed update channel.

- [Pull request checks and local verification](docs/releasing.md#before-merging-a-pull-request)
- [Publishing a numbered release](docs/releasing.md#making-a-release)
- [Where OS and standalone node releases are published](docs/releasing.md#release-ownership)
- [Updating the bundled node](docs/releasing.md#putting-a-node-release-into-the-images)

## Documentation

| Document | Covers |
| --- | --- |
| [docs/first-boot.md](docs/first-boot.md) | From a new machine to a running node, step by step, and the settings you can give at creation |
| [docs/images.md](docs/images.md) | The three images, how a disk image differs from a container image, and why Docker cannot boot a disk |
| [CLOUD_PROVIDERS_REQUIREMENTS.md](CLOUD_PROVIDERS_REQUIREMENTS.md) | VM disk import, firmware, storage and provisioning requirements by cloud provider |
| [docs/operating.md](docs/operating.md) | Host access, service controls, logs, identity, and status reports |
| [docs/commands.md](docs/commands.md) | Common SSH and Docker commands, the interactive console, and the full `fortis` command reference |
| [docs/firewall.md](docs/firewall.md) | Public firewall reports, administrator request history, and kernel counters |
| [docs/sandbox.md](docs/sandbox.md) | Install and operate the gVisor sandbox for agent applications and inspect jobs |
| [docs/releases.md](docs/releases.md) | Publishing node releases, how hosts fetch them, automatic updates and their settings, and which releases a host can run |
| [docs/automatic-rollback.md](docs/automatic-rollback.md) | Crash-loop recovery, preserving writes, and a local signed-update Docker walkthrough |
| [docs/https-policy.md](docs/https-policy.md) | TLS version and key exchange policy, client verification, and Merkle Tree Certificates |
| [docs/maintenance-cache.md](docs/maintenance-cache.md) | HTTPS handover and rollback, cache eligibility, memory and connection budgets, diagnostics, and a Docker test |
| [docs/backup.md](docs/backup.md) | Backup and restore |
| [docs/wallet-recovery-plan.md](docs/wallet-recovery-plan.md) | Proposed wallet failover, sync recovery and host restore |
| [docs/wallet-planned-maintenance-task.md](docs/wallet-planned-maintenance-task.md) | Implementation plan for FortisWallet standby preparation and continuity during signed updates |
| [docs/next-steps.md](docs/next-steps.md) | Plans for building more of the host system from pinned sources |
| [Node and Node OS backlog](https://github.com/FortisNet/node/blob/main/TODO.md) | Deferred network, release and platform work |
| [docs/fortis-did.md](docs/fortis-did.md) | The node's post-quantum identity and the key service that keeps its keys from the node |
| [OPERATING_SYSTEM.md](OPERATING_SYSTEM.md) | Host architecture and the components Node OS runs and supervises |
| [image/README.md](image/README.md) | Exactly what is in the images, and why |
| [FortisWire in the Node OS kernel](image/kernel/fortiswire) | Built into the x86-64 VM kernel by default. The driver requires AES instructions and a successful AEGIS-128L self-test. Eligible managed internet sessions use kernel UDP record protection. Authentication, route policy and TUN remain in userspace. |
| [FortisWire verification](tools/fortiswire/kernel-lab/README.md) | Boot checks, negative controls, sanitizer tests and the [ARM64 three-way comparison](https://github.com/FortisNet/fortiswire/tree/main/papers/matrix#native-arm64-three-way-comparison). On ARM64 loopback, kernel FortisWire delivered **39.5% higher throughput** for 1,400-byte bursts and **44.9% lower median latency** for 64-byte round trips than standalone FortisWire. |
| [FortisWire and the kernel](docs/fortiswire-kernel-check.md) | WireGuard removal, retained cloud networking, packet path and boot evidence |
| [docs/kernel.md](docs/kernel.md) | Build and boot the source-pinned Linux kernel used by the VM disk |
| [docs/sources.md](docs/sources.md) | Upstream source pins, archive verification, and the signed package snapshot |
| [docs/development.md](docs/development.md) | Layout of the code, the gate, release builds and the rules the design keeps |
| [docs/manual-node-debug-test.md](docs/manual-node-debug-test.md) | Build a node from your checkout, copy it into Docker or over SSH, and test it with `fortis update --unsigned` |
| [docs/releasing.md](docs/releasing.md) | What the pipeline builds and publishes, how to check a download, and how a release is made |
| [docs/release-signing.md](docs/release-signing.md) | How node releases are signed and pinned, and what to do when a release, the key or the secret is lost (for people and AI agents) |
| [CHANGELOG.md](CHANGELOG.md) | Changes by Node OS release |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to prepare, verify, and submit a change |
| [GOVERNANCE.md](GOVERNANCE.md) | Maintainers and how project decisions are made |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Expectations for participating in the project |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability privately |

## Building

Use Docker, Python 3 and `make` to run the verification gate and compile
the orchestrator. The image build combines the orchestrator with a signed
node release to produce a disk image and two container images.

- [Run verification and build the orchestrator](docs/development.md#building-and-testing)
- [Build the disk and container images](docs/development.md#building-the-images)

### Trying your changes on your own computer

Preview the host pages in a browser with sample data, or start a Docker
host to exercise first boot, HTTPS and the console. The Docker lab can
also install a build from a local FortisNet Node checkout.

- [Preview the host pages](docs/development.md#seeing-the-pages-while-you-change-them)
- [Build and test a local Docker host](docs/development.md#trying-a-container-image-on-your-own-computer)
- [Test changes from the node checkout](docs/development.md#testing-changes-to-the-node)

## License

[Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE).

---

[FortisNet](https://fortisnet.io) | [Blockchain](https://blockchain.fortisnet.io) | [XFN](https://token.fortisnet.io) | [Wallet](https://wallet.fortisnet.io)
