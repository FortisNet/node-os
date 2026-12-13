# Node OS VPN driver removal check

The x86_64 guest kernel now provides TUN and standard networking for userspace tunnels. Node OS starts no VPN service. The aarch64 and x86_64 containers use the host's kernel. Building a container cannot remove a driver from its host.

## Scope

The OS no longer builds the WireGuard host helper, lease manager, peer statistics or administration commands. It no longer publishes the old dashboard, provides its socket, or adds its firewall hooks. Input and forwarding retain default-drop policies. The old service ID remains reserved and the launcher strips the legacy helper socket variable to prevent persisted settings from enabling a route in an older application.

The separately signed FortisNet Node executable has its own release cycle. This change does not rewrite that executable, existing volumes, installed hosts or historical artifacts. Before upgrading a host that provides tunnels, migrate clients, revoke outstanding leases and switch the service off on the previous version. Retain an authorised recovery image. The lab implementation of FortisWire does not replace a live VPN service.

## Local evidence

Tests used Linux 6.18.66-fortis, config SHA-256
`155f1246bf73da306bf7391e7ba3212f501b7af99fd4b33013078358df98b237`.
The kernel SHA-256 was
`1aa0c79916476d2babe3b518070e043eb07c0019b7e6d3ac88abe535e7f2fa8b`.
Two fresh offline builds produced byte-identical kernel images and identical checksum manifests.
The [configuration check](../tests/kernel_baseline_test.py) accounts for the retired driver and four dependent kernel crypto options. The vendor comparison baseline remains unchanged.

| Check | Result |
|---|---|
| x86_64 VM package root | 72 packages, no wg, kernel matched the independent build |
| x86_64 and aarch64 container roots | 29 packages each, no wg |
| Older development base | Offline APK purge removed only the retired tools package |
| Kernel direct boot | Passed with virtio-blk, virtio-scsi and NVMe |
| Limine BIOS boot | Passed all three storage controllers |
| Limine UEFI boot | Passed all three storage controllers |
| Controller and package regression tests | make test passed. The numbered-version test also passed in a separate numbered build |
| Legacy settings and stale reports | No socket mount or activation, service command rejected, old dashboard files unavailable through GET and HEAD |

The package tests built offline APK repositories with disposable test keys. Each guest used a temporary test init, two emulated CPUs, 1 GiB memory and no external NIC. The firmware tests used the project GPT disk creator with Limine. Each boot checked the live kernel config and TUN device, then ran the statically linked FortisWire fixtures from the node repository at `169f19c` with ephemeral credentials. The supervisor verified 256 bidirectional deliveries at inner sizes 64 and 1,420. Group tests covered renewal, worker loss, recovery and expiry. The datagram test grouped and restored 32 encrypted records and exercised forced fallback. Finally each guest loaded the new nftables rules, checked the forwarding chain and powered off.

The virtual machines exercised the kernel and disposable packet path. They did not run normal cloud provisioning, validate a production release signature or test physical NICs. Run the [release boot suite](kernel.md#boot-the-release-disk-in-qemu) on the final signed image and qualify the [provider matrix](../CLOUD_PROVIDERS_REQUIREMENTS.md) separately.

## Size comparison

| Component | Previous bytes | Candidate bytes | Reduction |
|---|---:|---:|---:|
| x86_64 bzImage | 26,612,736 | 26,547,200 | 65,536 |
| Stripped aarch64 development controller | 8,022,608 | 7,825,360 | 197,248 |

The kernel comparison uses the earlier cached r0 build with the same source pin and a different builder image ID. Both controllers used GCC 13, identical development flags and dependencies, comparing the previous checkout at `5f8da84` with this change. These component sizes span different architectures. They do not measure a compressed image delta.

## Release preparation

Follow the [kernel rebuild procedure](kernel.md#build-twice-in-clean-trees). Run `python3 tools/ci_build.py verify-kernel DIRECTORY` on the four kernel artifacts. The [offline snapshot builder](../tools/build_apk_snapshot.py) checks the artifact set and configuration before signing. The previous kernel fails that check. A new [signed snapshot and index pin](sources.md#signed-apk-repository) is required for the r1 VM kernel. Keep the signed release path intact.

## Repeating the supervised worker checks

Use an isolated development machine with the sibling Node checkout, a trusted disposable x86_64 VM root tarball, the verified OpenSSL 3.5.10 source archive in `.deps` and cached images `fortis-node-native-build:local-x86_64`, `fortis-disk-tools:qa-arm64` and `fortis-compat-qemu-boot:latest`. Run from this checkout.

```sh
sh tools/fortiswire/check.sh build/fortiswire-kernel /absolute/path/to/vm.tar
```

The [runner](../tools/fortiswire/check.sh) checks kernel provenance and compiles temporary static fixtures from the sibling source. It builds a disposable ext4 disk with ephemeral credentials. QEMU boots the same kernel without a NIC using snapshot-backed virtio block, virtio SCSI and NVMe devices. The [guest init](../tools/fortiswire/guest-init) checks TUN and driver configuration, runs the local supervisor, renewal, private point link and segmentation tests, then loads the forwarding policy. Each boot must report success. The firewall check confirms that the policy loads after the tests. It provides no evidence of live exit traffic or external leak protection.

The script never installs a VPN daemon into the release image. It tests direct kernel boot. Firmware boot and cloud-provider qualification are separate checks.

On 13 December 2026 the full runner passed all three disk configurations with Node revision `5629768` and the kernel above. Each guest exercised three bidirectional handovers with an independent local producer. The first SCSI experiment exposed a test-channel failure. The producer now reads the pause command before sending its final count and exiting. The corrected fixture passed the repeat boots and a clean rebuild.

A second run on 13 December 2026 with Node revision `a935547` passed virtio block, virtio SCSI and NVMe. The new `point_guest` fixture starts two `fortis-link` processes with separate test keys, connected loopback UDP sockets and transient TUN interfaces. It checks that a single grant cannot forward a queued packet, exchanges 1,420-byte IPv4 packets in both directions after mutual approval, and requires clean peer shutdown. All three boots checked that the WireGuard driver and helper were absent. This fixture requires the sibling Node point profile and adds no files to the shipped image.
