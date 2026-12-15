# FortisWire kernel experiment

Native WireGuard processes encrypted packets in Linux. This experiment builds a FortisWire interface into the Linux kernel used by a disposable FortisNet Node OS guest. The release image still uses a supervised userspace gateway. The driver is absent from the release build, and the test disk runs a diagnostic init instead of the distribution's service stack.

## Reproduction

Check out the matching [Node branch](https://github.com/FortisNet/node/tree/experiment/fortiswire-kernel/vpn) as a sibling of node-os. From node-os on a development machine with Docker, amd64 container support, Python 3, OpenSSL and Git, run

```sh
sh tools/fortiswire/kernel-lab/run.sh >kernel-lab.log 2>&1
grep FWLAB kernel-lab.log
```

The build needs access to image and source repositories. Optionally set FW_AEGIS_SOURCE to the absolute path of a libaegis checkout containing the pinned commit. The build uses the Node OS Linux source and verifies that olddefconfig preserves the x86-64 configuration. It adds the driver only to the temporary source tree. The kernel glue uses GPL-2.0-only. The generated header retains the upstream licence. No release signing, host route change or external network interface is needed.

Two negative boots check that the control device is absent without the flag or without AES instructions. Require both FWLAB-GATED lines. Each of four subsequent boots uses a disposable disk, fresh certificates, two virtual CPUs and 1 GiB RAM. Require four FWLAB-PASS lines, sixteen FWLAB-RTT rows and a zero exit status. The launch script also checks the kernel log. See the [measurement notes](https://github.com/FortisNet/node/tree/experiment/fortiswire-kernel/papers/matrix) for interpretation.

## Boundaries and failure behaviour

* A boot flag, AES instructions and a successful AEGIS-128L vector check are required. The test uses the pinned libaegis one-shot code with a 16-byte tag. Only the crypto translation unit uses SIMD inside kernel FPU sections.
* A diagnostic fortiswired authenticates a loopback session via DTLS. Only PID 1 with CAP_NET_ADMIN can pass the connected UDP socket and two fresh directional secrets to the driver. The client retires its record state before the write. Failure requires a fresh session. This interface is private to the fixture.
* fwlab0 permits one unfragmented IPv4 UDP packet per record between 192.0.2.1 and 192.0.2.2, up to 1,420 bytes. One work item serialises transmission with a 64-packet pending queue. One receive thread authenticates before advancing a 64-record replay bitmap. Each direction is limited to 2^20 sequence numbers. The lease stops forwarding after 300 seconds. Bringing the device down stops both paths and wipes the keys. Restart is rejected.
* Both paths check tampering, truncation, oversized datagrams, unauthenticated counter jumps, duplicated and expired counters, wrong routes, invalid member counts, recovery, 13 sizes and a 32-packet burst. These tests do not establish memory safety or race freedom.

## Release gates

Keep the experiment isolated. The fixed-address guest cannot serve an app. Multi-peer authorisation, seamless key changes, roaming, revocation, IPv6, external routing and a managed service remain open. Require sustained load, authenticated Flutter exits, failure recovery and independent review of the driver, secret lifecycle and cryptography before release.

## Native ARM64 on Apple Silicon

Run from node-os with the matching Node branch, Xcode command-line tools, Docker Desktop on ARM64, Python 3 and OpenSSL. These are isolated guest tests. No host routes or shared storage are attached to the guest.

```sh
sh tools/fortiswire/kernel-lab/run-arm.sh >native.csv
SANITIZE=1 sh tools/fortiswire/kernel-lab/run-arm.sh
```

The Apple Virtualization framework runs four native ARM64 vCPUs with 1 GiB RAM. The locally signed launcher has the virtualization entitlement. The initramfs carries disposable certificates, an isolated traffic generator and the two userspace workers. Only the research configuration builds Linux WireGuard, with architecture-specific ChaCha and Poly1305, for comparison. The ARM crypto glue uses AESE with a zero key followed by AESMC and XOR to reproduce AESENC semantics. Every measured boot must pass the same AEGIS-128L vector. The release kernel configuration stays unchanged.

The ARM guest installs both ends of a loopback pair as lab1 and lab2. A diagnostic generator performs the mutual DTLS handshake before handing off both directions. Benchmark boots use the same image for all treatments. The separate sanitizer build enables generic KASAN and UBSAN. It exercises short and oversized inputs, 1,024 checked exchanges in each direction simultaneously, teardown under pressure, failed reactivation and three burst sizes. The harness rejects kernel warnings, sanitizer diagnostics, failed transfer checks and incomplete runs. See the [native observations](https://github.com/FortisNet/node/tree/experiment/fortiswire-kernel/papers/matrix#native-arm64-three-way-comparison).
