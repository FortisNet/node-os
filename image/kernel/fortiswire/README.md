# FortisWire in the Node OS kernel

The normal [x86-64 build](../build-kernel.sh) links this directory into Linux with Kbuild. No module loader, external source checkout or opt-in flag is needed. The optional boot argument `fortiswire=off` suppresses registration. CPU AES support and the AEGIS-128L known-answer test must succeed before `/dev/fortiswire` is registered. The check compares encryption and decryption with the pinned 16-byte-tag test vector.

The original /dev/fortiswire control device is restricted to PID 1 with CAP_NET_ADMIN. No listener, default route or VPN interface is created at startup. A diagnostic init can supply a fresh authenticated loopback socket, directional secrets and an absolute deadline. The driver accepts one unfragmented IPv4 UDP packet per record on a fixed address pair. Its queues and session slots are bounded. See the [test harness and control contract](../../../tools/fortiswire/kernel-lab/README.md). This interface is for isolated testing. It cannot serve the managed internet gateway.

## Internet gateway

The same hardware and known-answer tests gate a separate root-only device, `/dev/fortiswire-gateway`. The managed dispatcher opens it with CAP_NET_ADMIN before dropping privileges. It negotiates a dedicated AEGIS-128L extension for internet profiles. After mutual DTLS authentication and peer pinning, each connection gets a separate descriptor, including during renewal. The worker binds the connected IPv4 UDP socket and fresh directional keys exactly once. It clears exported key material on both success and failure.

The kernel handles UDP record I/O, AEGIS-128L, nonce assignment and the 8,192-record replay window. A mutex serializes each session. Records carry 1–1435 plaintext bytes, a 5-byte authenticated prefix and a 16-byte tag. Only authenticated sequences advance the window. Writes consume their sequence even if the socket is congested. The gateway hands off a four-minute lifetime and the kernel also limits each direction to 2²⁰ records. Closing the last descriptor releases the socket and clears session memory.

The session descriptor also offers an optional batch interface, version 1. A worker probes it once and, if it is there, seals or opens up to eight records per call. Each record still gets its own sequence, tag, replay decision and expiry check, and no plaintext leaves the kernel before its tag has verified. A worker that does not probe, or a driver that does not answer, uses the single-record calls, so old and new workers and drivers interoperate. A datagram the path refuses as too large is reported as dropped: its sequence is spent and the session continues. The [FortisWire lab report](https://github.com/FortisNet/fortiswire/tree/main/docs/benchmarks/two-guest-lab) has the driver test and the measurements.

The daemon still authenticates clients, checks lease status, validates inner IP routes and moves packets through TUN. The standalone four-packet aggregation benchmark does not describe this path. There is no automatic listener. Peers that do not negotiate the gateway extension use the existing DTLS transport. Once selected, a failed installation ends the connection. This path needs independent review before release.

## Source integrity

The kernel build includes only Makefile, crypto.c, crypto.h, driver.c, gateway.h and upstream.h. It hashes the SHA-256 manifest of those six inputs into kernel.provenance. CI independently checks the manifest and keys its cache on the inputs. The implementation and integration glue are GPL-2.0-only. The one-shot implementation in upstream.h retains the upstream MIT licence.

To verify the imported header, use a local [libaegis checkout](https://github.com/aegis-aead/libaegis/tree/fb173f3ea32e16c1c93c43035804ba6daf3adc59) containing that commit. From node-os run

```sh
stage=$(mktemp -d)
python3 tools/fortiswire/kernel-lab/prepare.py "$FW_AEGIS_SOURCE" "$stage"
cmp "$stage/upstream.h" image/kernel/fortiswire/upstream.h
```

The importer reads the committed update routine, common one-shot functions and licence directly from Git. Keep its pin in sync with the Node OS runtime library and the standalone worker. SIMD instructions are confined to crypto.c with explicit kernel FPU ownership at its call sites.

## Updating the source pin

Edit the [FortisWire driver](https://github.com/FortisNet/fortiswire/tree/main/kernel) upstream. This directory is an offline source package. The kernel build checks [source.lock](source.lock) before compilation and records the six-file digest in kernel.provenance. CI compares the files against Git blobs at the pinned revision.

From the Node OS root, after reviewing the full upstream commit, run

```sh
python3 -B tools/fortiswire/vendor.py --update ../fortiswire "$REVIEWED_COMMIT"
python3 -B tools/fortiswire/vendor.py --compare ../fortiswire
python3 -B tests/ci_build_test.py
```

Set the FortisWire checkout ref in .github/workflows/gateway-health.yml to the same commit. Review the source diff and repeat the [guest tests](../../../tools/fortiswire/kernel-lab/README.md) before release. The update reads committed blobs only. The normal image build needs no sibling checkout.
