# Next steps: a host system of our own

Node OS uses a pinned Linux kernel and a signed package snapshot with a compatible Alpine cloud seed. The direction is a host system that holds only what a FortisNet host needs, built from sources we pin, with our own programs in place of a general-purpose distribution's. This document records where that stands, what was decided, and the steps that remain. It is a plan, not a description of the code: where a step is done, the document for that part of the code is the reference.

## Why

A host does one job: it boots, brings up the network, runs the orchestrator, and the orchestrator runs the node. The image holds about 80 Alpine packages, and most of them are there to make a general-purpose distribution work: a package manager, a service manager, a shell, setup scripts, cloud tooling.

| What we want | What Alpine packages give us today |
|---|---|
| The same commit always builds the same image | Alpine replaces a package version when it publishes an update and removes the old one, so an old image cannot be built again |
| Nothing changes on a host unless we change it | The signed snapshot pins exact package versions |
| A system small enough to read in full | About 80 packages, most of which the host never uses after boot |
| No general-purpose tools for an intruder to use | A shell and a package manager are in every image |

## Step 1: stop pinning Alpine package versions — done

Until December 2026 the repository held a list of the exact version of every package (`image/packages.*.lock`), and an image build stopped when Alpine had published anything newer. The list could detect a change but not prevent one, because Alpine no longer serves the old version. In practice every Alpine security update stopped the image build on whatever change happened to be in review, until someone refreshed the list by hand.

The old list and its switch (`FORTIS_UPDATE_PACKAGE_LOCK`) were removed. During that transition:

- Image builds took the newest packages from Alpine. Builds of one commit could differ.
- Which packages are in an image, and why, is still fixed and checked: [image/packages.why](../image/packages.why), [image/packages.remove](../image/packages.remove).
- The exact versions in an image are in the SBOM published with it.
- The base image is still pinned by its hash, and the weekly scan ([scan.yml](../.github/workflows/scan.yml)) still fails when an image holds a vulnerability that Alpine has fixed.

The release pipeline now uses the immutable snapshot introduced in Step 2.

## Step 2: build what we ship from pinned sources

Keep Alpine's layout and tools for now, but stop taking binaries from Alpine's servers at build time.

1. List what stays in the image and where each comes from: the kernel, the C library (musl), the bootloader, OpenSSH, `crun`, `nftables` and its libraries, the WireGuard tool, `e2fsprogs`, and gVisor for the sandbox.
2. For each, pin a source release by hash in the repository, as [gvisor_runtime.json](../sandbox/gvisor_runtime.json) and the Mbed TLS archive already are.
3. Build them in a container whose own image is pinned, and keep the results in a package repository that we publish and sign. An image build installs from that repository only.
4. Build the kernel from our own configuration, with only the drivers and features a host uses.
5. Rebuild a released image from its commit and compare it with the published one, in CI.

The [source manifest and fetch tool](sources.md) are in place. Linux has a
verified source pin. The x86_64 release disk [boots the source-built
kernel](kernel.md) directly from the GPT root PARTUUID, with built-in
drivers. CI checks the kernel builds and the packaged disk. Phase 3 adds the pinned userspace recipes and the BusyBox security
backport to the [source candidate checks](sources.md#phase-3-userspace-candidates).
Release assembly installs the pinned [signed snapshot](sources.md#signed-apk-repository)
with networking disabled. Full image comparisons remain pending. Further driver changes depend on the
[cloud hardware evidence](../CLOUD_PROVIDERS_REQUIREMENTS.md).

Done when: an image build reaches no third-party server, and building one commit twice gives the same files.

What this adds: we follow the security announcements of everything in the list ourselves. Alpine does that for us today. The weekly scan stays, and each pinned source needs an owner who watches its releases.

## Step 3: our own init and host setup

Replace the distribution's service manager and setup scripts with our own programs, one at a time. The orchestrator already supervises the node, so part of the logic exists.

| Replace | With | Notes |
|---|---|---|
| OpenRC and the service scripts | A small init (process 1) in C++ that mounts file systems, starts the orchestrator, the key service, the sandbox supervisor and broker, and restarts them | Start here. Everything else depends on it |
| `dhcpcd`, `ifupdown-ng`, `bridge` | Network setup in the orchestrator: DHCP or a fixed address | One network device per host today |
| `chrony` | A small time client, or the kernel's clock discipline with one trusted source | Certificates and update signatures depend on the clock |
| `tiny-cloud`, `alpine-conf` | First-boot setup in the orchestrator ([first-boot.md](first-boot.md) describes what it does today) | Each cloud provider hands over keys and addresses differently |
| Most of `busybox` | Nothing: the programs above do not call a shell | See "debugging" below |

Do not replace:

- **Cryptography and TLS.** Use upstream cryptography. OpenSSL handles inbound server TLS; Mbed TLS handles outbound HTTPS.
- **SSH.** If operators log in remotely, keep OpenSSH or another audited server.
- **The kernel, the C library, the bootloader, `crun`, gVisor, `nftables`, WireGuard's kernel side.** Built from pinned sources in step 2, not rewritten.

Done when: an image boots to a healthy node with our init as process 1 and no OpenRC, on every provider the images support, in the same disposable-machine tests the images pass today.

Open question, to settle before starting: **debugging a host without a shell.** Either a second image variant that includes a shell, or remote diagnostics complete enough that nobody needs one. The `fortis` console and the host's pages are a start.

## Step 4: whole-image updates, and no package manager

1. Two system partitions. An update writes the other one, the bootloader starts it once, and the host goes back to the old one if the node does not become healthy. The node's own update already works this way ([automatic-rollback.md](automatic-rollback.md)); this extends it to the system.
2. The system partition is read-only and its contents are verified at boot.
3. Remove `apk`, the shell and what remains of Alpine's base layout.
4. Sign the system image with the release key ([release-signing.md](release-signing.md)).

Done when: an image contains no package manager and no shell, and a host updates its whole system, and returns from a bad update, without a person.

## Order and size

Each step can be released on its own, and the work can stop after any of them.

| Step | Size | Depends on |
|---|---|---|
| 1 | Done | |
| 2 | Weeks | A decision on where the package repository is published |
| 3 | Months, mostly in testing across providers | Step 2, and the debugging question |
| 4 | Months | Step 3 |

Steps 3 and 4 should wait until the sandbox for agent applications and its payment layer are released: those are the product, and this is the ground under it.

## The node

This plan is about the host system only. The node ([FortisNet/node](https://github.com/FortisNet/node)) is one static program that the orchestrator runs in a sealed container; it brings no packages of its own and needs no change for any of these steps. Its release build uses an Alpine container as a toolchain, pinned by hash, and that is a separate, smaller question.
