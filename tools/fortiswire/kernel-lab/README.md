# FortisWire kernel verification

The normal x86-64 VM kernel build includes FortisWire. These tests boot that same kernel with a diagnostic init on a disposable disk. They leave the managed internet gateway and existing signed images unchanged.

## Reproduction

Check out the matching [Node branch](https://github.com/FortisNet/node/tree/experiment/fortiswire-kernel/vpn) as a sibling of node-os. From node-os on a development machine with Docker, amd64 container support, Python 3, OpenSSL and Git, run

```sh
sh tools/fortiswire/kernel-lab/run.sh >kernel-lab.log 2>&1
grep FWLAB kernel-lab.log
```

The build needs access to image and source repositories. Optionally set FW_AEGIS_SOURCE to the absolute path of a libaegis checkout containing the pinned commit. The build uses the Node OS Linux source and verifies that olddefconfig preserves the x86-64 configuration. The build stages the in-tree driver into a fresh copy of Linux. The harness verifies the committed upstream header against the pinned source. The kernel glue uses GPL-2.0-only. The generated header retains the upstream licence. No release signing, host route change or external network interface is needed.

Two negative boots check that the control device is absent with the explicit disable flag or without AES instructions. Require both FWLAB-GATED lines. Each of four subsequent boots uses a disposable disk, fresh certificates, two virtual CPUs and 1 GiB RAM. Require four FWLAB-PASS lines, sixteen FWLAB-RTT rows and a zero exit status. The launch script also checks the kernel log. See the [measurement notes](https://github.com/FortisNet/node/tree/experiment/fortiswire-kernel/papers/matrix) for interpretation.

## Boundaries and failure behaviour

* Registration is on by default and requires AES instructions and a successful AEGIS-128L vector check. Use `fortiswire=off` to disable it. The test uses the pinned libaegis one-shot code with a 16-byte tag. Only the crypto translation unit uses SIMD inside kernel FPU sections.
* A diagnostic fortiswired authenticates a loopback session via DTLS. Only PID 1 with CAP_NET_ADMIN can pass the connected UDP socket and two fresh directional secrets to the driver. The client retires its record state before the write. Failure requires a fresh session. This interface is private to the fixture.
* fortiswire0 permits one unfragmented IPv4 UDP packet per record between 192.0.2.1 and 192.0.2.2, up to 1,420 bytes. One work item serialises transmission with a 64-packet pending queue. One receive thread authenticates before advancing a 64-record replay bitmap. Each direction is limited to 2^20 sequence numbers. Forwarding stops at the earlier authenticated endpoint deadline, at most 300 seconds from session creation. Bringing the device down stops both paths and wipes the keys. Restart is rejected.
* Both paths check tampering, truncation, oversized datagrams, unauthenticated counter jumps, duplicated and expired counters, wrong routes, invalid member counts, recovery, 13 sizes and a 32-packet burst. These tests do not establish memory safety or race freedom.

## Release gates

Keep the experiment isolated. The fixed-address guest cannot serve an app. Multi-peer authorisation, seamless key changes, roaming, revocation, IPv6, external routing and a managed service remain open. Require sustained load, authenticated Flutter exits, failure recovery and independent review of the driver, secret lifecycle and cryptography before release.

## Native ARM64 on Apple Silicon

Run from node-os with the matching Node branch, Xcode command-line tools, Docker Desktop on ARM64, Python 3 and OpenSSL. These are isolated guest tests. No host routes or shared storage are attached to the guest.

```sh
sh tools/fortiswire/kernel-lab/run-arm.sh >native.csv
SANITIZE=1 sh tools/fortiswire/kernel-lab/run-arm.sh
```

The Apple Virtualization framework runs four native ARM64 vCPUs with 1 GiB RAM. The locally signed launcher has the virtualization entitlement. The initramfs carries disposable certificates, an isolated traffic generator and the two userspace workers. Only the research configuration builds Linux WireGuard, with architecture-specific ChaCha and Poly1305, for comparison. The ARM crypto glue uses AESE with a zero key followed by AESMC and XOR to reproduce AESENC semantics. Every measured boot must pass the same AEGIS-128L vector. The x86-64 VM kernel does not include WireGuard.

The ARM guest installs both ends of a loopback pair as lab1 and lab2. A diagnostic generator performs the mutual DTLS handshake before handing off both directions. Benchmark boots use the same image for all treatments. The separate sanitizer build enables generic KASAN and UBSAN. It checks two independent leases, short and oversized inputs, 1,024 checked exchanges in each direction simultaneously, teardown under pressure, failed reactivation and three burst sizes. The harness rejects kernel warnings, sanitizer diagnostics, failed transfer checks and incomplete runs. See the [native observations](https://github.com/FortisNet/node/tree/experiment/fortiswire-kernel/papers/matrix#native-arm64-three-way-comparison).

## Session lifetime and isolation

The diagnostic loader and driver share a guest-private 80-byte write format. The first 64 bytes hold transmit and receive secrets in local direction order. The next 16 contain an absolute monotonic deadline, a connected socket descriptor and a client or server role. The interface uses the guest native ABI. Kernel and init must be built together. No key bytes go into command lines, reports or logs.

Both ends receive the earlier of their two deadlines. The kernel rejects expired or overlong grants, inconsistent role order and wrong socket types. It checks expiry at interface activation, submission, encryption and delivery. The guest uses the same Linux monotonic clock throughout. Expiry stops forwarding. Closing the interface performs key erasure. This fixture assumes a trusted init and has no independent revocation feed or suspend-aware clock.

The ARM lease check uses a second handshake and the address pair 192.0.2.3 and 192.0.2.4 on lab3 and lab4. It verifies delivery on both links, rejection of a third pair, refusal to reuse transferred endpoints, expiry of the short lease and continued delivery on the first link. Slots are never recycled during a boot. These are independent test sessions with the same lab certificate identities. Seamless replacement of an existing flow remains untested in the kernel.
