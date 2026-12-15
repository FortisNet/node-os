# How FortisWire uses the Node OS kernel

The [x86-64 VM build](../image/kernel/build-kernel.sh) links the [FortisWire driver](../image/kernel/fortiswire) into Linux by default. It preserves TUN, UDP and provider networking. Containers use their host's kernel. Previously signed images are unchanged.

On AES-capable CPUs Linux checks AEGIS-128L before registering the root-only control device. The boot argument `fortiswire=off` disables registration. No interface, public listener or route starts automatically. The diagnostic device accepts fresh, privileged loopback sessions on a fixed IPv4 UDP route. It protects one packet per record. See the [guest tests](../tools/fortiswire/kernel-lab/README.md).

The standalone fixed-route worker prefers AEGIS-128L for eligible peers and can authenticate up to four queued packets together. The managed internet gateway requires explicit activation. Build the worker with the FortisWire static build script and the pinned libaegis dependency. The worker opens `/dev/fortiswire-gateway` before dropping privileges. After a mutually authenticated DTLS handshake with an eligible client, the worker installs fresh keys and a connected socket on a new session descriptor. The kernel handles UDP records, AEGIS-128L and replay checks. Each record protects one packet. Userspace still applies device permissions and IP policy and transfers packets through TUN.

Without a negotiated extension, the session uses DTLS. If the negotiated kernel handoff fails, the connection closes. Test for bidirectional kernel records as well as the expected public IP. An IP check alone cannot distinguish the two paths. See [London verification](../tools/fortiswire/kernel-lab/README.md#london-internet-exit).

## Source ownership

The [FortisWire repository](https://github.com/FortisNet/fortiswire) owns the driver, portable library, standalone workers, wire specification and paper. Node OS keeps [six pinned driver inputs](../image/kernel/fortiswire/README.md#updating-the-source-pin) for offline builds. Run `python3 -B tools/fortiswire/vendor.py` to check their digest or add `--compare ../fortiswire` to compare them with the committed source. Integration tests additionally use the sibling fortiswire checkout. Node OS owns the kernel configuration, guest harness, firewall and gateway services.

## What changed in the x86-64 image

Commit `6212ed4` changed the [release config](../image/kernel/config.x86_64). The [original Alpine baseline](../image/kernel/config.x86_64.baseline) remains the reference for the supported hardware. The comparison below uses the previous **Node OS** configuration as the starting point.

| Layer | Change | Consequence |
|---|---|---|
| Kernel driver | `CONFIG_WIREGUARD=y` became unset. Its debug option disappeared. | The VM image no longer provides the WireGuard driver. |
| Kernel crypto | Kconfig dropped `CONFIG_CRYPTO_LIB_CHACHA20POLY1305`, `CONFIG_CRYPTO_LIB_CURVE25519`, `CONFIG_CRYPTO_LIB_CURVE25519_ARCH` and `CONFIG_CRYPTO_LIB_CURVE25519_GENERIC`. | Those kernel selections were dependencies of the retired driver. The built-in FortisWire path uses AEGIS-128L. The managed gateway uses OpenSSL in userspace. |
| Virtual interface | Kept `CONFIG_TUN=y`, `CONFIG_INET=y`, `CONFIG_IPV6=y` and `CONFIG_NET_NS=y`. | The gateway can create a temporary IP interface. The default exit carries IPv4. The optional exit/2 also carries IPv6 inside IPv4 DTLS. |
| UDP | Kept normal UDP sockets and `CONFIG_NET_UDP_TUNNEL=y`. | FortisWire uses a normal UDP socket. The supervised benchmark can also use UDP segmentation and receive aggregation. The exit client sends individual records. |
| Forwarding | Kept `CONFIG_NETFILTER`, `CONFIG_NF_TABLES`, `CONFIG_NF_CONNTRACK`, `CONFIG_NF_NAT`, `CONFIG_NFT_NAT` and `CONFIG_NFT_MASQ` built in. | The test gateway can permit selected traffic and translate client addresses. Building support does not switch on forwarding or grant access. |
| Cloud hardware | The removal diff changed no network or storage driver. | VirtIO, ENA, gVNIC, Hyper-V networking and NVMe remain available. See [hardware rationale](../image/kernel/hardware.why) and the [provider matrix](../CLOUD_PROVIDERS_REQUIREMENTS.md). |

### Follow a managed internet gateway packet

1. The client routes an inner IP packet to TUN. The userspace worker checks the packet, encrypts it and sends a UDP datagram to the gateway.
2. The gateway worker authenticates the record, checks the leased source and destination policy, and writes the inner packet to `fwpoint0`.
3. Linux applies the forwarding firewall. In the [temporary cloud test](../tools/fortiswire/README.md), eligible packets leave through `eth0` with the gateway's public source address. The test allows public TCP 443 and DNS to 1.1.1.1 over UDP 53.
4. Linux connection tracking reverses address translation on replies. The gateway worker reads the returned IP packet from TUN, checks it and encrypts it for the client.

The [staging helper](../tools/fortiswire/staging-gateway.sh) changes per-interface forwarding and adds temporary firewall rules. It removes those rules and restores forwarding on exit. The stock image starts no gateway. A successful tunnel on an existing droplet proves connectivity on that host. Only a boot of the candidate image checks its specific kernel and package set.

### Check a proposed kernel change

Run from the Node OS repository root.

```sh
git diff 6212ed4^ 6212ed4 -- image/kernel/config.x86_64
python3 -B tools/kernel_config.py
python3 -B tests/kernel_config_test.py
python3 -B tests/kernel_baseline_test.py
```

The [required options](../image/kernel/required.why) and [forbidden options](../image/kernel/forbidden.why) document the configuration policy. The tests compare the release configuration against that policy and the vendor baseline. Boot and provider tests are separate.

## Userspace changes and upgrade scope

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

The kernel file was 64 KiB smaller (about 0.25%). This measures storage size. Measure runtime memory separately. The kernel comparison uses the earlier cached r0 build with the same source pin and a different builder image ID. Both controllers used GCC 13, identical development flags and dependencies, comparing the previous checkout at `5f8da84` with this change. These component sizes span different architectures. They do not measure a compressed image delta.

## Release preparation

The [base snapshot](../image/apk-snapshot.conf) `2026-12-14.1` carries `fortis-linux 6.18.66-r1`. The [runtime snapshot](../image/apk-runtime-snapshot.conf) and [signed root archives](../image/runtime-rootfs.conf) share `2026-12-14.2`. Both VM profiles contain the [verified kernel](https://github.com/FortisNet/node-os/actions/runs/49314864464) with SHA-256 `1aa0c79916476d2babe3b518070e043eb07c0019b7e6d3ac88abe535e7f2fa8b`. Both container profiles use the host kernel. The VM roots contain 47 packages each and the containers 26 each.

For future changes, follow the [kernel rebuild procedure](kernel.md#build-twice-in-clean-trees) and run `python3 tools/ci_build.py verify-kernel DIRECTORY` on the four kernel artifacts. The [offline snapshot builder](../tools/build_apk_snapshot.py) checks provenance before signing. Regenerate the signed runtime packages and [root archives](sources.md#signed-runtime-root-archives) for both architectures. Update the snapshot and root pins together. The 0.9.0 archives still contain the retired package and the old VM kernel and must fail inventory verification.

## Repeating the supervised worker checks

Use an isolated development machine with the sibling FortisWire checkout, a trusted disposable x86_64 VM root tarball, the verified OpenSSL 3.5.10 source archive in `.deps` and cached images `fortis-node-native-build:local-x86_64`, `fortis-disk-tools:qa-arm64` and `fortis-compat-qemu-boot:latest`. Run from this checkout.

```sh
sh tools/fortiswire/check.sh build/fortiswire-kernel /absolute/path/to/vm.tar
```

The [runner](../tools/fortiswire/check.sh) checks kernel provenance and compiles temporary static fixtures from the sibling source. It builds a disposable ext4 disk with ephemeral credentials. QEMU boots the same kernel without a NIC using snapshot-backed virtio block, virtio SCSI and NVMe devices. The [guest init](../tools/fortiswire/guest-init) checks TUN and driver configuration, runs the local supervisor, renewal, private point link and segmentation tests, then loads the forwarding policy. Each boot must report success. The firewall check confirms that the policy loads after the tests. It provides no evidence of live exit traffic or external leak protection.

The script never installs a VPN daemon into the release image. It tests direct kernel boot. Firmware boot and cloud-provider qualification are separate checks.

On 13 December 2026 the full runner passed all three disk configurations with Node revision `5629768` and the kernel above. Each guest exercised three bidirectional handovers with an independent local producer. The first SCSI experiment exposed a test-channel failure. The producer now reads the pause command before sending its final count and exiting. The corrected fixture passed the repeat boots and a clean rebuild.

A second run on 13 December 2026 with Node revision `a935547` passed virtio block, virtio SCSI and NVMe. The new `point_guest` fixture starts two `fortis-link` processes with separate test keys, connected loopback UDP sockets and transient TUN interfaces. It checks that a single grant cannot forward a queued packet, exchanges 1,420-byte IPv4 packets in both directions after mutual approval, and requires clean peer shutdown. All three boots checked that the WireGuard driver and helper were absent. This fixture requires the sibling Node point profile and adds no files to the shipped image.

## Native server and private gateway checks

Use the sibling FortisWire checkout for the current boot runner. The boot runner builds `fortiswired` into the temporary test disk. The guest exercises two connections to the same listener with different client source ports. It checks that the idle server owns no TUN, stops the daemon with the second connection active and requires both the peer and the interface to close. The server supports one configured peer and has no automatic production startup.

The separate [gateway runner](../tools/fortiswire/gateway-test.sh) uses a disposable Docker engine. Supply a trusted local Node OS image with `/usr/sbin/nft` and the matching architecture. It needs the same cached builder, Python, OpenSSL and Linux TUN prerequisites as the FortisWire private link lab. From this checkout, use a fresh package directory and set `NODE_OS_IMAGE` to the local image tag.

```sh
(cd ../fortiswire && sh vpn/build-fortiswire.sh build/point-gateway)
sh tools/fortiswire/gateway-test.sh ../fortiswire/build/point-gateway "$NODE_OS_IMAGE"
FW_FLUTTER_TEST=1 sh tools/fortiswire/gateway-test.sh ../fortiswire/build/point-gateway "$NODE_OS_IMAGE"
```

The optional last command also needs a sibling Flutter checkout with dependencies installed. It runs the desktop controller and dashboard tests against the same gateway after the forwarding checks.

### What the test verifies

The client and server share one internal bridge. The server and a separate backend share another. Only the server namespace enables IPv4 forwarding. A temporary process from the Node OS image loads the checkout's [base firewall](../image/files/nftables.nft) without host-specific includes and adds narrow test rules inside that namespace. No ports are published. Only the client and server receive TUN access.

The [traffic checks](../tools/fortiswire/gateway_check.py) use the private DNS handshake first. They then address 192.0.2.2 on port 18443. Destination translation directs that single service to the test backend. Source translation makes the backend see the server's second address. The backend verifies this address for both TCP and UDP. The client verifies the SHA-256 of a 256 KiB TCP stream and a 1 KiB UDP datagram. Two negative probes must time out and increment separate firewall counters. They cover TCP 443 on the gateway and a second backend port outside the forwarding grant.

This exercises the Docker host kernel and Node OS firewall tooling. The QEMU boot runner separately exercises the Node OS kernel without an external NIC. Neither test enables public egress. Full destination routing, general DNS resolution, cross-tenant isolation and live provider tests remain open.

On 13 December 2026 all three guest boots passed with Node `416f1b3`. The separate ARM64 Docker gateway test passed both translated flows, both drop counters and the seven Flutter tests. The lab package used server SHA-256 `872a7af99682b9803ecfc6d7af5d00dd801a0bd67fc9db877d3bc8bde9642058` and client SHA-256 `5cb1046d92258352fe88f1353123cb9511f0533350a114fe20000005e27b02cd`.

### Shared gateway qualification, 14 December 2026

The optional [routed IPv6 check](../tools/fortiswire/routed-v6.sh) exercises forwarding, return routing and nftables in Docker namespaces using the Node OS firewall tools. Both counters advanced. It does not boot the candidate kernel. No driver, boot configuration, IRQ affinity, queue setting or host route changes were required. Production networking still needs actual candidate boots and NIC tests on the supported providers.


### Local kernel and mobile rerun, 14 December 2026

The direct kernel runner passed virtio block, virtio SCSI and NVMe with Linux 6.18.66-fortis, kernel SHA-256 `1aa0c79916476d2babe3b518070e043eb07c0019b7e6d3ac88abe535e7f2fa8b`. The original VM root archive was unavailable. The temporary disk used a container export of the cached x86_64 Node OS test root `fortis-node-os:fortiswire-exit-x86_64` (image ID `sha256:663b23950f345ea7d12c8ea2f0f738c25f3686359ca35f460fa858d35b751a70`) plus the runner's own init, credentials and fresh x86-64 test binaries. These were offline kernel boots without a NIC. The guest checked the absence of WireGuard and exercised TUN and local packet fixtures. The release VM package set, normal initialization, provider hardware, firmware boot and release signatures were outside this run.

The [Android stream test](../tools/fortiswire/README.md#android-ipv6-and-uninterrupted-tcp) ran separately with the Docker host kernel. The Android client kept one TCP connection through scheduled renewal using a routed IPv6 endpoint behind the gateway. The QEMU guest did not carry this traffic. No kernel configuration was changed.

### Default build verification, 15 December 2026

The standard x86-64 build produced Linux 6.18.66-fortis with SHA-256 `96022094ad43d86f26116bf6b44180710436c5fd1e6813ff85a1064b0dd7a8ca`. The driver input manifest digest was `38cb0396cb80e8730ae94ae118f6b276a8b0f1f8867575c6e33c905e8ffcc7c2`. CI's local verifier accepted the kernel, configuration and driver provenance.

Four QEMU boots without an opt-in flag passed the AEGIS-128L vector, DTLS handoff, bidirectional UDP at 13 sizes, replay rejection and shutdown checks. Two negative boots confirmed that the control device was absent with AES instructions disabled and with the explicit boot opt-out. The separate native ARM64 research kernel passed five KASAN and UBSAN checks for lease isolation, stress, mixed bursts, small and large packets. These boots used disposable roots. The managed service and cloud provider images were not deployed.
