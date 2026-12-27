# Managed FortisWire gateway

**Qualification only, disabled by default.** This path supports one iOS or Android device per assigned slot on one IPv4 gateway. Fixed slots accept one to four explicitly approved outer IPv4 addresses. Opt-in roaming slots can reauthenticate from unknown public IPv4 addresses. The issuer signs one-day certificates. See [mobile enrollment and renewal](fortiswire-mobile-enrollment.md) for the app invitation flow. Manual profiles require operator renewal. The stock image never enables this service. It contains the gateway program only when `image/fortiswire-gateway.conf` pins a signed package.

## Trust boundaries

- The mobile app creates a signing key locally. The operator transfers a one-use invitation to the device over an authenticated channel. The invitation contains the issuer public key, so anyone able to substitute it can select another issuer. Treat the proof and profile as private.
- A dedicated issuer machine holds the VPN CA and a restricted SSH identity for one gateway. Keep the OS release signing keys entirely separate. The issuer checks account ownership, proof of possession and gateway credentials before requesting a grant.
- The gateway receives a client certificate and its SHA-256 digest. It checks the certificate against the CA, client purpose and exact DNS identity. The worker requires the specific pinned certificate at handshake. A privileged broker creates the Linux TUN after admission. The worker loads the server key, then drops supplementary groups, switches to UID and GID 65533 and clears capabilities. Reserve that identity for the worker.
- The administration channel is restricted SSH. There is no public enrollment listener, shared test password or anonymous admission.

## Prepare a qualification image

Build the matching static package in the FortisWire checkout with `sh vpn/point/build-static.sh aarch64 vpn/build/managed`. Use a new output path and select the architecture of the target. Verify the artifact through the release process before installation. Published disks use the package pinned in `image/fortiswire-gateway.conf`, when there is one, which is [signed through its own workflow](release-signing.md#signing-the-fortiswire-gateway). Use a dedicated test image with the updated [PID 1](../image/kernel/fortis-init.cpp), TUN, nftables and IP forwarding support.

1. Install the root-owned executable at `/usr/libexec/fortis/fortiswired`. Leave the enable marker absent during setup.
2. On persistent storage, create `/var/lib/fortis/fortiswire` owned by root with mode 0711. All ancestors must be trusted. Add root-owned `ca.pem`, `server.pem`, `server.key` (0600) and `gateway.conf`. Use a dedicated P-256 CA and server certificate with DNS SAN `server.test` and explicit serverAuth. Keep the CA private key on the issuer. Never copy lab fixtures into a deployment.
3. For example, `exit 10.10.0.1 10.10.0.2 10.10.0.3` binds the first address locally and allows two outer peer addresses. The first peer uses UDP 41202, fwpoint0 and inner 192.0.2.1. The second uses UDP 41203, fwpoint1 and 192.0.2.3. Up to 32 slots are supported. Slot order is persistent. Reordering can change the association between an address and a certificate. Use `private` instead of `exit` only for private link testing.
4. Render the exit policy offline with `python3 tools/fortiswire/gateway_policy.py gateway.conf eth0`, using the actual uplink. Review the output alongside the entire host ruleset. The fragment depends on the [base firewall](../image/files/nftables.nft) with default-drop forwarding and belongs in its `/etc/fortis/firewall.d/` include directory. The default `--profile web` allows TCP 80/443 and TCP/UDP DNS to 1.1.1.1. For general VPN traffic, `--profile internet` (also accepted as `--public-transport`) permits other TCP/UDP traffic and restricts port 53 on both transports to that resolver. It does not filter encrypted DNS on other ports. Rules drop tunnel input to the host and reserved IPv4 destinations, check the slot source and uplink, and masquerade forwarded traffic. Review additional provider and management ranges before use. IPv6 forwarding is outside this profile.
5. Validate the firewall policy first. The supervisor does not install rules. For the `exit`, `paid-exit` and `token-exit` modes it turns on IPv4 forwarding each time it starts the gateway, including after a reboot, and does not start the gateway if that fails. Setup must load the firewall before the gateway can start. Private modes leave forwarding alone. Check boot order, time sync and persistent state. Only then provision the root-controlled `/etc/fortis/fortiswire.enabled` marker. After successful boot PID 1 runs `fortiswired --gateway`, logs to `/var/log/fortiswire.log` and waits five seconds after exit before restarting. Removing the marker requests termination. Once the gateway has stopped, PID 1 turns forwarding off again, unless it was already on before the gateway started. Verify stopped processes, TUNs and UDP listeners before removing forwarding rules. Retain all revocation records across rollback.

## Authenticated roaming

Use a whole slot token `roam` only for devices that need changing network addresses. For example, `exit 10.10.0.1 roam 10.10.0.3` enables roaming on UDP 41202. Port 41203 stays restricted to 10.10.0.3. An address list cannot include `roam`. Slot order, certificate identity, assigned inner address, DNS and exit policy stay unchanged.

The generated firewall accepts new tuples on the selected uplink and local address only, excludes the configured reserved IPv4 ranges and limits new traffic per roaming port to 40 packets per second with a burst of 16. The base firewall handles established flows. Clients need a reachable public IPv4 path. A private network upstream of the host may require a reviewed fixed-source deployment instead.

The [gateway handshake](https://github.com/FortisNet/fortiswire/blob/main/docs/protocol/specification.md#managed-roaming-admission) checks return reachability with a short-lived DTLS cookie and verifies the pinned device certificate on every reconnect. A reply to the cookie alone grants no route. Revocation applies across all paths. A malicious reachable peer can still delay admission. This is an isolated qualification feature pending overload testing and review.

To roll back, stop the supervised gateway, restore the previous source list and corresponding firewall together, preserve the denial registry, and verify the listener after restart. Never reinterpret a roaming token as a wildcard in a fixed-source build.

## Reconnecting from a second approved network

Use a comma-separated list without spaces for one device. For example, this configuration has two slots.

```text
exit 10.10.0.1 10.10.0.2,10.10.0.4 10.10.0.3
```

Slot 1 can reconnect from either .2 or .4 on UDP 41202. Slot 2 remains restricted to .3 on UDP 41203. Use the addresses seen by the gateway after NAT. Each slot keeps one identity, one inner address and one revocation record. The gateway checks the source before starting DTLS. A new connection must complete certificate authentication against the active pin before receiving the route. This is a new session. Open TCP connections may break.

Use matching gateway and policy generator revisions. Reject duplicates within a slot, empty entries, wildcards, ranges and the local address. To change a list, disable the service, verify it has stopped, update the configuration and firewall together, then restart and check the allowed and denied paths. The listener reads the source list at startup. Reverting to a single address requires updating both files as well. Preserve slot order and the device registry.

The [isolated test](https://github.com/FortisNet/fortiswire/blob/main/vpn/point/README.md#managed-gateway-qualification) uses disposable Linux networks. It cannot establish behavior on mobile carrier NAT or physical devices.

## Restrict both SSH hops

On the gateway provision a dedicated `fortis` account without wheel membership, password access or any other key. Use root-controlled authorized keys. Bind the issuer's SSH public key with this prefix and allow only the matching doas rule, as in [ssh-test.sh](../tools/fortiswire/ssh-test.sh).

```text
restrict,command="doas -n /usr/libexec/fortis/fortiswired --manage" ssh-ed25519 <issuer-management-public-key>
```

```text
permit nopass fortis as root cmd /usr/libexec/fortis/fortiswired args --manage
```

Install the [C++23 issuer](../tools/fortiswire/service/issuer.cpp) at `/opt/fortis/issuer` with OpenSSL 3, SQLite and OpenSSH. Keep the executable root-owned and read-only. Give a dedicated service user a private directory with mode 0700. Store `ca.pem`, `ca.key`, `server.pem`, `gateway.identity` (private SSH key), `gateway.hosts` (independently verified SSH host key), `admin.ip` (management IPv4) and `accounts.json` there. Protect private keys with mode 0600. Example account policy for a gateway reachable at 10.10.0.1 follows.

```json
{"gateway":"10.10.0.1","slots":{"1":"team-a","2":"team-b"}}
```

Bind each operator public key to an account with a fixed forced command. Disable all interactive and password access. Never pass a caller-provided account or command line. The example paths assume a dedicated issuer host.

```text
restrict,command="/opt/fortis/issuer /srv/issuer team-a" ssh-ed25519 <operator-public-key>
```

## Enroll, revoke and recover

Send one JSON object of at most 2048 bytes on stdin per SSH connection, then close stdin. Use a pinned SSH host key on the operator machine. The CLI returns one JSON result. Do not log proof bodies or profiles.

1. Send `{"action":"invite","slot":1}`. Transfer the entire result to **Device enrollment** in the app. Select **Create proof**. The invitation expires after ten minutes. A signing attempt consumes it even when verification fails.
2. Send `{"action":"issue","slot":1,"device":"…","proof":"…"}` using the two base64 strings returned by the app. The issuer commits the grant request before delivery. After gateway acknowledgement, transfer the resulting signed JSON to **Install profile**.
3. Send `{"action":"status","slot":1}` to obtain the issuer state and certificate fingerprint. For replacement, compare that digest with **Show device ID for revocation** on a disconnected device or a previously verified inventory record. For a lost device, authenticate the owner separately.
4. Send `{"action":"revoke","slot":1,"fingerprint":"…"}` using all 64 lowercase hex digits. The gateway persists a deny file keyed by the DER certificate digest. A delayed grant cannot restore that certificate. Replaying an old revoke leaves a new certificate untouched. **Revoked** acknowledges durable denial. The worker checks pins about every 200 ms. Confirm termination separately. Local profile removal alone does not revoke access.
5. On a transport error, query status. Use `{"action":"retry","slot":1}` for an unacknowledged grant or revoke, or to recover an active signed profile. A pending revoke is unconfirmed and the device might still have access. Run `/opt/fortis/issuer /srv/issuer --retry-revocations` locally under the issuer identity on a monitored, non-overlapping schedule. It retries only revocations and exits with failure for unresolved slots. No scheduler is installed automatically.
6. Keep account bindings until revocation succeeds. A failed claim in state `issuing` permits a new invitation after the original TTL. Revoke active credentials before re-enrollment. Back up the issuer SQLite registry and gateway state consistently. Restoring an old gateway snapshot without current deny files can restore revoked access. Keep the gateway offline until reconciled.

## Repeatable checks

Run from Node OS with sibling FortisWire and VPN checkouts. Set PKG to a matching static package, ROOT to an extracted matching Node OS runtime root with sshd, and IMAGE to the disposable Node OS userspace image from the [test guide](../tools/fortiswire/README.md).

```sh
python3 -B -m unittest discover -s tools/fortiswire -p 'test_*.py'
sh tools/fortiswire/ssh-test.sh "$PKG" "$ROOT" "$IMAGE"
sh tools/fortiswire/supervisor-test.sh "$PKG"
FW_MANAGED_TEST=1 FW_PUBLIC_TRANSPORT=yes FW_FLUTTER_TEST=1 sh tools/fortiswire/internet-test.sh "$PKG" "$IMAGE"
```

SSH uses disposable host and client keys over Docker stdin. The supervisor test runs real PID 1 with a stub boot job. The internet check uses the host Linux VM kernel and a Docker management transport. These checks do not qualify a signed cloud image, a live management network or a physical phone. Release still requires protected issuer key handling, physical-device renewal, account recovery, mobile address changes, two independent exits, reboot and rollback drills, long-running device tests and independent review.

## Optional VM packaging and reboot test

For an x86_64 direct-init disk build set `FORTIS_VM_INIT=1`, `FORTISWIRE_PACKAGE` to the static package directory and `FORTISWIRE_MANIFEST_SHA256` to the independently approved SHA-256 of SHA256SUMS. Supply the detached SHA256SUMS.sig from offline signing. [Staging](../image/stage-fortiswire.py) checks the release signature, every package digest and the gateway ELF headers. It accepts two exact file sets: the `build-static.sh` output, and the output of the FortisWire [Static Linux gateway workflow](https://github.com/FortisNet/fortiswire/blob/main/.github/workflows/gateway.yml), which adds FortisAuth, SQIsign and libaegis notices and two source revisions. Any other file fails. The disk includes the server, all notices and revisions in the package and the signed manifest. It excludes the client. The filename carries the first twelve digest characters and /etc/fortis-image records the full digest. The package supplies neither credentials nor an enable marker.

Run the [offline reboot test](../tools/fortiswire/managed-boot.sh) from Node OS with a verified kernel directory, signed x86_64 VM reduced root archive with adjacent .sig and matching static package.

```sh
sh tools/fortiswire/managed-boot.sh "$KERNEL_DIR" "$ROOT_ARCHIVE" "$X86_PACKAGE"
```

The test uses a disposable signing key for the package and rejects a modified binary. Two offline QEMU boots share one temporary filesystem. The first verifies disabled startup without forwarding, enables the supervised listener and revokes a grant. The second checks that the old grant stays denied, accepts a replacement, and stops the listener and forwarding when disabled. Both check that forwarding is on while the gateway runs. Expect MANAGED-REVOKED and MANAGED-RECOVERED. This exercises PID 1 with a test startup job. A signed cloud disk still needs boot, upgrade and rollback qualification with preserved denial records.

## FortisNet Account qualification

With the matching node build, paid-exit preserves the existing exit firewall rules and adds signed lease enforcement in fortiswired. Paid-private is for isolated gateway tests and cannot render an Internet exit policy. The additional command `fortiswired --leases` requires a separate restricted publisher identity and a root-owned lease.pub in the managed state directory. Keep the issuer's --manage identity separate. A certificate alone cannot activate a paid slot. See the sibling account-page/docs/operations.md for the public key format, rollout checks and incident handling. This feature does not enable the service in the stock image.
