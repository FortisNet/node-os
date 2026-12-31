# Global VPN gateway enrollment · Stage 3.26

Use this procedure on a **fresh, prepared machine**. Existing London gateways keep their current configuration. This is the regional enrollment path for the new controller. An older released image may still show only the legacy capacity commands.

## What enabling means

Enabling requests approval. It creates a local key and a public identity that the issuer can read through a trusted SSH alias. A pending machine carries no customer traffic. No management key, gateway CA private key or product signing key is copied from the issuer to the VM.

```text
Fresh machine
  │  doas fortis vpn enable
  ▼
Local enrollment request and identity
  │  pinned issuer reads enrollment
  ▼
Pending in VPN Admin
  │  compare fingerprint, city, country, then approve
  ▼
Certificate and public verification files installed
  │  PID 1 checks firewall, forwarding and gateway
  ▼
Signed registration, grant synchronization and canary
  │  issuer releases pins and directory membership
  ▼
Ready after fresh checks and capacity
```

### Before enabling

* Confirm the signed Node OS build has the new command. Confirm the signed gateway disk is mounted and `doas fortis vpn protocol` reports the intended transport. Check `/dev/fortiswire-gateway`, `/dev/net/tun`, `/usr/libexec/fortis/fortiswired` and `/usr/libexec/fortis/fortis-register`.
* The VM needs persistent key storage and a working node identity service. Obtain a unique public IPv4. Check which interface owns the uplink and whether a provider-level firewall or NAT changes the observed source. This profile uses IPv4.
* Configure the control plane according to `account-page/docs/stage-3.26.md`. It needs a unique hostname, pinned SSH identity, pool membership, location, external monitor, dedicated monitor credentials and a release driver. Verify monitoring from another network.
* Never copy a disk containing live node identity or gateway key material into a second region. Do not disable an existing gateway to try to enroll it again.

### Commands

| Command with `doas fortis vpn` | Result |
| --- | --- |
| `enable` | Create or reuse a pending request and display its public enrollment. Refuses a legacy live profile. |
| `enrollment` | Read the current identity, public key, digest, cloud hints and marker status. Missing local request fails. |
| `activate` | Issuer-only JSON on stdin, capped at 32 KiB. Verifies the target identity, certificate, name and local key. Refuses a running profile with the marker present. |
| `status` | Inspect the live supervisor, capacity limit, drain status and number of clients. |
| `drain` | Stop accepting new sessions while current clients finish. |
| `quiesce` | Remove the enable marker only after the supervisor reports drain mode and zero clients. Retain enrollment for a certificate replacement. |
| `resume` | Leave local drain mode after maintenance. A database retirement drain is a separate operation. |
| `disable` | Remove enable and enrollment markers. Intended for final withdrawal after retirement. Does not wait for clients or destroy keys. |

The first two commands display public enrollment information. Use the 64-character fingerprint for comparison. The issuer recomputes it over the original bytes of the registration identity followed by the public PEM. Changing either identity invalidates the approval. The printed `enabled` flag reports a file on disk. Use `status` and the remote checks to determine whether the gateway is serving.

## What gets written

Under `/var/lib/fortis/fortiswire` the controller takes a root-controlled directory, keeps `server.key` at mode 0600 and creates `regional-request`. It uses a non-blocking local lock in `/run`. Repeated enable calls reuse the key. If the node identity service is temporarily unavailable, repair the service and retry. Do not delete the key.

On activation the controller writes the verified leaf, CA, product CA, separate admission and lease public keys, gateway configuration and channel profile. It writes the registration identity metadata to `/etc/fortis/registration.json` and the verified uplink name with the internet policy to `/etc/fortis/fortiswire.firewall`. The final write creates `/etc/fortis/fortiswire.enabled`. Individual files are replaced atomically. A failed multi-file installation can leave partial files with the marker absent. Retry using the same key after investigating the failed step.

The gateway uses `token-exit` with 32 roaming listener entries, an expanded limit of 256 channels, eight dedicated channels and one canary. These are different quantities. The fresh live admission limit starts at 64. The consumer budget can be smaller. See [the managed gateway firewall and channel guide](fortiswire-managed-gateway.md) and [independent health evidence](../tools/fortiswire/discovery/README.md).

## Example troubleshooting

| Observation | Check next |
| --- | --- |
| Enable reports existing configuration | Stop. Determine the current owner. This is not an automatic migration. |
| Pending fingerprint differs | Reject the request and check the machine, SSH host key and the original console output. |
| Approved, marker missing | Inspect issuer logs for identity, certificate, interface and file errors. |
| Marker present, no supervisor | Inspect `/var/log/fortiswire.log`, the signed gateway package, firewall and TUN. |
| Supervisor running, no listing | Check monitor slot 32, independent DNS and exit evidence, publisher acknowledgment, advertisement signature and rollout revision. |
| Closed for new users after maintenance | Check local drain and account state independently. Resume only after the planned work is complete. |
| Renewal waiting | Inspect connected clients and the surviving peer. Never bypass the zero-client guard to accelerate rotation. |

### Disposable verification

Build `build/native-controller` using the repository's Linux verification toolchain. Inside a disposable container only, run the following from the repository root. Replace `$IMAGE` with the local verification image. Do not bind the host root or real VPN devices into this test.

```sh
docker run --rm --network none \
  --device /dev/null:/dev/fortiswire-gateway \
  --device /dev/null:/dev/net/tun \
  -e DISPOSABLE_NODE=yes -v "$PWD:/work:ro" -w /work \
  "$IMAGE" python3 -B tests/regional_gateway_test.py
```

This runs the actual controller with test authority material, a stub registration agent and a synthetic supervisor. It checks repeat enrollment, private key mode, identity continuity, bad certificates, invalid interfaces, activation, quiescence and retirement. The separate `build/vpn_firewall_rules_test` and `build/access_lists_test` exercises cover rule generation and access-list delivery. No packet crosses a real tunnel in these tests. A fresh VM, real signed boot, packet test and reboot are still required for release qualification.
