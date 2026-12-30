# Managed FortisWire gateway

**Qualification only, disabled by default.** This path supports one iOS or Android device per assigned slot on one IPv4 gateway. Fixed slots accept one to four explicitly approved outer IPv4 addresses. Opt-in roaming slots can reauthenticate from unknown public IPv4 addresses. The issuer signs one-day certificates. See [mobile enrollment and renewal](fortiswire-mobile-enrollment.md) for the app invitation flow. Manual profiles require operator renewal. The stock x86-64 disk image contains the signed gateway program but never enables it. Container and ARM64 images do not contain it.

## Trust boundaries

- The mobile app creates a signing key locally. The operator transfers a one-use invitation to the device over an authenticated channel. The invitation contains the issuer public key, so anyone able to substitute it can select another issuer. Treat the proof and profile as private.
- A dedicated issuer machine holds the VPN CA and a restricted SSH identity for one gateway. Keep the OS release signing keys entirely separate. The issuer checks account ownership, proof of possession and gateway credentials before requesting a grant.
- The gateway receives a client certificate and its SHA-256 digest. It checks the certificate against the CA, client purpose and exact DNS identity. The worker requires the specific pinned certificate at handshake. A privileged broker creates the Linux TUN after admission. The worker loads the server key, then drops supplementary groups, switches to UID and GID 65533 and clears capabilities. Reserve that identity for the worker.
- The administration channel is restricted SSH. There is no public enrollment listener, shared test password or anonymous admission.

## Prepare a qualification image

Build the matching static package in the FortisWire checkout with `sh vpn/point/build-static.sh aarch64 vpn/build/managed`. Use a new output path and select the architecture of the target. Verify the artifact through the release process before installation. Published x86-64 disks include the package pinned in `image/fortiswire-gateway.conf`, which is [signed through its own workflow](release-signing.md#signing-the-fortiswire-gateway). Use a dedicated test image with the updated [PID 1](../image/kernel/fortis-init.cpp), TUN, nftables and IP forwarding support.

1. Install the root-owned executable at `/usr/libexec/fortis/fortiswired`. Leave the enable marker absent during setup.
2. On persistent storage, create `/var/lib/fortis/fortiswire` owned by root with mode 0711. All ancestors must be trusted. Add root-owned `ca.pem`, `server.pem`, `server.key` (0600) and `gateway.conf`. Use a dedicated P-256 CA and server certificate with DNS SAN `server.test` and explicit serverAuth. Keep the CA private key on the issuer. Never copy lab fixtures into a deployment.
3. For example, `exit 10.10.0.1 10.10.0.2 10.10.0.3` binds the first address locally and allows two outer peer addresses. The first peer uses UDP 41202, fwpoint0 and inner 192.0.2.1. The second uses UDP 41203, fwpoint1 and 192.0.2.3. Up to 32 slots are supported. Slot order is persistent. Reordering can change the association between an address and a certificate. Use `private` instead of `exit` only for private link testing.
4. Use the matching VM init and base firewall. Remove any earlier, manually generated FortisWire include from the candidate image before activation. Keep provider and management range restrictions in the host firewall. The offline Python renderer remains a legacy lab helper.
5. Select your uplink and exit profile in the root-owned file `/etc/fortis/fortiswire.firewall`. Use a single line such as `ens5 internet`. The default when absent is `eth0 web`. Web allows TCP ports 80 and 443, plus TCP and UDP DNS to 1.1.1.1. Internet allows other TCP and UDP traffic while retaining that DNS restriction. Both deny private and reserved destinations. The managed path is IPv4 only.
6. Create the root-controlled `/etc/fortis/fortiswire.enabled` marker after provisioning. Remove it to stop. Wait for the gateway to exit and verify cleanup before changing the profile, pins or provisioning. Preserve all revocation records.

## Automatic firewall lifecycle

The [VM supervisor](../image/kernel/fortis-init.cpp) owns the switch. The [base policy](../image/files/nftables.nft) starts with empty VPN chains and default-drop forwarding. The [native renderer](../image/kernel/vpn-firewall.hpp) validates the registry, profile and ceiling, then submits the listener, forwarding and masquerade rules as **one nftables transaction**. Only after success does PID 1 enable IPv4 forwarding and start the gateway. Private profiles leave forwarding and exit rules alone.

- **Example startup.** With `exit 10.10.0.1 10.10.0.2` and `ens5 web`, one uplink accepts UDP 41202 from the configured peer. Only fwpoint0 with source 192.0.2.1 may use its matching exit route. Traffic from a tunnel addressed to the host is dropped before established traffic is accepted.
- **Example expansion.** With 32 listeners and a coordinated token-exit ceiling of 256, the filter binds 256 interface/address pairs. The last pair is fwpoint255 and 198.51.100.128. No extra inbound ports open. A live limit reduction from 256 to 32 leaves the pairs installed while established connections drain.
- **Disable or crash.** The supervisor waits for gateway exit, restores forwarding only if it enabled it and clears only the VPN chains. Unexpected exit starts a five-second retry delay. Cleanup failures are retried before restart. A rejected policy or unavailable forwarding keeps the gateway offline.
- **Reboot.** The persistent marker requests a fresh transaction after the base firewall loads. Disable the gateway before replacing the complete host ruleset. A full firewall reload clears the dynamic chains, so start the gateway again afterwards.

Inspect `nft list chain inet fortis vpn_listen`, `vpn_forward`, `vpn_egress`, `vpn_divert`, `vpn_accelerator_in`, `vpn_accelerator_out` and `nft list chain ip fortis_vpn post`. Check `fortis vpn status` and actual permitted and denied traffic. A disabled profile should have empty dynamic chains. The permanent host-input guard stays in place.

Run `python3 -B tools/fortiswire/firewall-test.py /path/to/fortiswired` with a native static gateway and the local test images. This exercises the 15 ceilings, failed transaction, real TUN traffic, restart and cleanup. The deliberate missing-chain error tests atomic rejection. The managed boot harness separately verifies two boots with a signed root and a disposable gateway package signature.

## Programs beside the gateway

The x86-64 disk image contains everything a gateway needs. All of it is off until an operator sets the gateway up.

| Program | What it does | When it runs |
| --- | --- | --- |
| `native-controller … access-lists` | Fetches the signed list of allowed devices from the account service and passes it to `fortiswired --leases`, which checks the signature, age and revision | PID 1 runs it while the gateway is on and `/var/lib/fortis/fortiswire/lease.pub` exists |
| `fortis-register` | Reports the gateway to the public directory | PID 1 runs it while the gateway is on, `/etc/fortis/registration.json` exists and the key service runs |
| `fortis-receipt` | Checks and publishes the result of the external health check | Only when the monitor calls it over restricted SSH |
| `channel-guard` | Lets a controller on another host change the capacity in small steps | Only when the controller calls it over restricted SSH |

The account service recognizes a gateway by its public IPv4 address, so add the address there first. The request runs as UID 10009 without privileges. Reserve that identity. The log is `/var/log/fortis-access-lists.log`. It records only changes, for example `access lists are current`.

The agent is part of the signed gateway package. Images up to v0.14.0 do not have it.

To set up a new gateway:

1. Prepare the keys, certificates and `gateway.conf` in `/var/lib/fortis/fortiswire`, with `lease.pub` for signed access lists, as described above.
2. Restrict the SSH keys of the issuer, the monitor and the controller to one command each. See [SSH](#restrict-both-ssh-hops) and [health and capacity access](../tools/fortiswire/discovery/README.md).
3. Add the address to the account service and approve the identity in the directory. Then write `/etc/fortis/registration.json`.
4. Create `/etc/fortis/fortiswire.enabled`. Check `fortis vpn status`, both logs and the public directory.

## TCP accelerator

**Experimental, on by default for exit gateways.** Without it the gateway only forwards a customer's TCP connections. With it the gateway ends web connections (TCP 80 and 443) itself and opens a second connection to the website, so it can resend lost data quickly and use BBR on both halves. [How it works, tests and measurements](https://github.com/FortisNet/fortiswire/blob/main/docs/tcp-accelerator.md)

It needs a gateway package built from FortisWire `c6331422` or later, which `image/fortiswire-gateway.conf` pins. With an older package the process exits at start, PID 1 tries again every five minutes and traffic is forwarded as before.

PID 1 adds the rules with the gateway's other rules and runs `fortiswired --accelerate`. If the kernel or `nft` rejects these rules, the gateway starts without the accelerator.

Turn it off or on with the operator command. The setting survives a restart, and neither direction restarts the gateway.

```sh
doas fortis vpn accelerator          # on or off, and whether it accepts connections
doas fortis vpn accelerator off
doas fortis vpn accelerator on
```

`off` creates the root-owned file `/etc/fortis/fortiswire.accelerator-off` and `on` removes it. PID 1 acts within seconds. When it is turned off, open accelerated connections break and new ones are forwarded. The rules stay loaded without effect.

- **What is accelerated.** New TCP connections to ports 80 and 443 at public addresses, from an exact tunnel interface and address pair, up to 128 per tunnel address and 1,024 in total. DNS, UDP and QUIC are not touched.
- **When it is full or stopped.** The `tproxy` rule needs a listener. Without one it does not match, and new connections take the normal forward path. The process closes its listener while it is full or while TCP memory on the host is short.
- **What the process may do.** It runs as UID and GID 65532 without capabilities. Reserve that identity. Its connections leave from the host and skip the forward policy, so `vpn_accelerator_out` limits that user to web ports at public addresses on the uplink and to answers into the tunnels. Everything else it sends is dropped and counted.
- **Tunnel isolation.** `vpn_accelerator_in` runs before the rule that drops traffic from tunnels to the host. It accepts only packets the divert rule marked.
- **Privacy.** Encrypted traffic stays encrypted. Plain HTTP passes through the memory of one more process. No address, name or per-customer count is logged.
- **Accounting.** Accelerated connections do not pass the counters in `vpn_forward` and `vpn_egress`. Look at `vpn_divert` and `vpn_accelerator_out` as well.

Run `COVERAGE=1 sh tools/fortiswire/accelerator-switch-test.sh` after changing the rules or the switch. It uses the real PID 1 with stub programs and fails if a line of them is not tested. `tests/vpn_firewall_rules_test.cpp` compares the rules word for word, and `required.why` keeps BBR in the kernel.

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

To change a source list, disable the service and verify it has stopped. Update the gateway configuration and enable it again. PID 1 rebuilds the source rules at startup. Preserve slot order and the device registry.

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

## Stage 2.9 — Change capacity without restarting

A slot is one open VPN tunnel on this node. A device can have a valid
certificate and still need an available slot before it can connect. Run
these commands as an administrator on the gateway. Keep issuer and
monitor SSH keys restricted to their existing commands.

| Command | Effect |
| --- | --- |
| `fortis vpn help` | Show the command list. |
| `fortis vpn status` | Read the live JSON snapshot. `vpn`, `vpn slots` and `vpn stats` return the same snapshot. |
| `fortis vpn slots set 24` | Save a total limit of 24 and apply it to the next admission. |
| `fortis vpn drain` | Pause new customer tunnels. Keep the saved limit. |
| `fortis vpn resume` | Reopen admissions up to that limit. |
| `fortis vpn accelerator [status\|on\|off]` | Show or change the [TCP accelerator](#tcp-accelerator). |
| `fortis vpn available` | Print the number of additional customer tunnels the local limit permits. |

**Capacity and listener count are separate.** Existing installations keep their saved limits. Unexpanded profiles support up to 32 listeners. With matching expanded gateway and account builds, place the provisioned ceiling in the root-owned registry file `app-channels.v1` as a decimal number with one trailing newline. A fresh expanded profile starts at up to 64, with a ceiling of 256 and one reserved monitor. Three dedicated channels leave 252 app places. A change to the provisioned ceiling requires a stop and start. Live admission adjustments within that ceiling do not.

For the London replacements, use the [256-channel profile](../tools/fortiswire/profiles/london/README.md).
It preserves eight dedicated routes and one monitor. At the initial limit of
64 that leaves 55 application places. A full 256 leaves 247. Check the
signed lease receipt on both gateways after each change. A healthy
monitor alone does not prove that the lease receiver accepted the update.


### Sizing larger machines

Treat 8,192 as a prospective aggregate target. The current route allocator has 256 identities. The publisher supports up to 504 proof IDs per checkpoint, and the directory supports 255 connected customers. Raising only the firewall bound would leave the other components unable to admit or route these devices.

For higher capacity, partition demand across independent gateway pairs, with one device assigned to one pair and failover within its pair. Each pair needs its own admission ledger, synchronized checkpoints, routing namespace, measured bandwidth and packet budget. The current account service has one pool, so this requires multi-pool support. At 252 app places per pair, 8,192 simultaneous app clients would require at least 33 such pairs before additional service headroom. For a larger single instance, first replace fixed route ranges, increase descriptor and queue capacity, distribute packet processing, and scale signed publication and telemetry. Test realistic packet rates and whole-host failure. CPU alone cannot qualify a ceiling.

### Example with 26 customers and a monitor

1. Run `fortis vpn slots set 24`. The monitor reserves one, so
   `clientTarget` becomes 23. All 26 customers stay online. The response
   shows `connected=26`, `draining=3` and `available=0`.
2. Three customers leave. At 23, the node is full. When another leaves,
   one new customer may join. No particular port or user is picked to leave.
3. Before maintenance, run `fortis vpn drain`. Check `fortis vpn status`
   until `connected` reaches zero. The monitor may still be connected.
   Established devices may renew on their existing tunnels, so the wait
   has no time limit. Ordinary expiry, disconnect and revocation still work.
   A fresh connection that needs a new tunnel must wait.
4. Run `fortis vpn slots set 32` while drained. Admissions stay paused.
   Run `fortis vpn resume` when ready. The next authorized request can
   connect without restarting the node or the gateway.

### How the limit works

```text
Device proves its identity and access rights
  ├─ Authorized renewal on the same tunnel → keep that tunnel
  └─ Needs a new tunnel → supervisor checks the current policy
       ├─ Reserved monitor → allow its own slot
       ├─ Draining, invalid policy or no space → deny this request
       └─ Space available → create one tunnel and pass it to the worker
```

One supervisor creates all tunnel interfaces, even with several workers.
The kernel removes the interface after its last owner closes it. The
supervisor counts the interfaces before each new admission, including
descriptors still in transit. No packet forwarding code reads the policy.
A concurrent registry write can briefly deny an admission. Retry once the
write finishes. An existing tunnel continues to carry traffic.

The root controller calls the installed `fortiswired --capacity` command
locally. Its live owner lock supplies the running profile. The CLI refuses
updates on an offline gateway. Changes are serialized, logged through
syslog and atomically saved in `/var/lib/fortis/fortiswire/capacity.v1`.
The file holds the total limit, the drain flag and a revision number.
Repeating a command without changing the state keeps the same revision.
The limit and drain flag survive restarts. A missing file uses the starting
limit. An unsafe or malformed file blocks new customer admissions. Restore
a known good root-owned copy under maintenance and verify status. Deleting
the file would also clear a drain. Check status after an interrupted write.

### Rollout and rollback

Install matching gateway and controller binaries in a maintenance window.
The **initial upgrade** needs the new supervisor running. Verify the
reported `provisioned`, `reserved` and `limit` before installing the matching
health receipt program. The next successful receipt advertises the smaller
of issuer inventory and local room. During a drain this is zero. Cached
listings can lag. The gateway enforces the decision immediately. A previous
receipt expires if the capacity query fails. Check a fresh signed listing
and a paid renewal before widening rollout.

This setting leaves listener ports, certificates, firewall rules, issuer
allocations and account free-window quotas unchanged. It cannot add a new
port or guarantee that a particular route is available. Lowering the
limit reverses an increase. For binary rollback, drain to zero first and
restore the compatible receipt program along with the gateway. Older
supervisors ignore this policy.

Keep the production ceiling at 32. Before a change to 64, qualify the
complete signed credential, allocation, firewall, discovery and mobile
paths on an isolated production-equivalent exit. Compare paid traffic
against mixed load at 32, 48 and 64. Measure sustained throughput, CPU,
memory, packet loss, tail latency, renewals and connection failures.
Require a successful drain and rollback under load before a canary.

## Checking the native managed handshake

Run `doas fortis vpn protocol` to query the installed gateway executable. This local command neither opens a connection nor changes the service. A candidate built with the new managed profile reports `managed_exit=DTLSv1.3 provider=OpenSSL`. An older build can list only its local TLS 1.2 suites. A capability line does not prove that a running worker has restarted into that version or that a particular peer has authenticated.

The gateway owns the handshake, certificate checks, authorization and session lifetime. The kernel retains the existing per-session packet interface. No TLS parser, signing key or new listener moves into the kernel or the Node web server. The native client and gateway need matching profiles. A DTLS 1.2-only consumer cannot connect to this managed profile.

This branch leaves the package generator, accepted manifest, signing workflow and image pin unchanged. The managed build uses the existing OpenSSL package layout. Confirm the approved release revision reports DTLS 1.3 before changing an image pin. Verify both endpoints, product admission, renewal and withdrawal on staging before cutover. Roll back matching binaries together.
