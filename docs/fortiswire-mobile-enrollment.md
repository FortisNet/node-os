# Mobile enrollment and renewal

This is a qualification service. No public DNS record, HTTPS service or signing infrastructure is provisioned by the repository. Use the [managed gateway guide](fortiswire-managed-gateway.md) first. Existing manual invites continue to require an operator to issue a profile and do not renew automatically.

## Invitation mode

The operator signs in to the issuer with an SSH key bound to a fixed account. The operator must verify the recipient before handing over an invitation. The app authenticates with the invitation and proves possession of its own P-256 signing key. This is invitation-based access. There is no end-user password, SSO or account recovery service.

The app invitation is a bearer credential until first use. Deliver it privately through an authenticated channel. Someone who steals an unused invitation can claim the slot. Do not include it in URLs, logs or support tickets. The app trusts the CA public key in the invitation and uses system TLS trust for the fixed enrollment origin. The issuer verifies the proof, authorizes the slot and requires a gateway acknowledgement before releasing the signed profile.

1. On the issuer, add `"enrollmentHost":"vpn.fortisnet.io"` alongside the existing gateway and slots in accounts.json. Both mobile clients require this exact host.
2. Use the existing account-specific forced command to submit `{"action":"app-invite","slot":1}`. Transfer its entire JSON response to the intended device within ten minutes.
3. Open **Device enrollment**, paste the invitation and choose **Enroll this device**. A connection still requires explicit user action and OS permission. The app generates the proof internally. The signing key stays on the device.
4. If a reply is lost, retry the same invitation with the same device key. A fresh proof over the same challenge recovers the signed result. A wrong key or revoked record fails. Check operator status before deleting device keys.
5. For a lost device, retrieve the current certificate fingerprint using the operator status command. It changes on renewal. Revoke that fingerprint and verify termination. If a rotation raced the request, check the current fingerprint and device ownership again. A stale fingerprint cannot revoke a replacement.

## Isolate the web tier

Run the [C++23 enrollment API](../tools/fortiswire/service/api.cpp) on its private Unix socket behind a trusted TLS reverse proxy. Only expose POST /api/enroll. The proxy must overwrite X-Forwarded-Proto with https. Reject plaintext, body sizes above 2048 bytes, redirects and untrusted forwarding headers at the edge. Bound request rates, worker count, timeouts and connection queues. Disable body logging, caching and error traces. Do not put issuer secrets, operator credentials or a gateway management identity on this host.

The web service identity needs a dedicated SSH key. Restrict it on the issuer to this forced command, replacing paths for the installation. The key must never be authorized for an operator account command.

```text
restrict,command="/opt/fortis/issuer /srv/issuer --device" ssh-ed25519 <web-tier-public-key>
```

Configure the SSH alias in root-controlled `/etc/fortis/enrollment_ssh_config` on the web host. Pin the independently verified issuer host key. Use a dedicated service user without an agent. For example,

```text
Host issuer
    HostName issuer.internal
    User enrollment
    IdentityFile /srv/web/issuer.identity
    UserKnownHostsFile /etc/fortis/issuer.hosts
    GlobalKnownHostsFile /dev/null
    IdentityAgent none
    ClearAllForwardings yes
    StrictHostKeyChecking yes
```

The device command accepts only a device public key for automatic discovery, or a slot, challenge, device public key and proof for issuance and renewal. It cannot select the account, invoke administrator actions or supply a gateway address. Both mobile clients verify the original signed byte format, including the historical iOS signature domain on Android.

## Rotation and failure behavior

The one-day certificate has a signed renewal time 18 hours after the issuer timestamp and a new random challenge. The tunnel checks at startup and on session reconnection, including the scheduled short-session refresh. This is separate from DTLS session renewal. There is no periodic job while the VPN is off.

The issuer checks the active certificate, same device key, account policy, timing, proof and pinned server. A conditional database update prevents a stale signer from publishing after revocation. The pending rotation records the old fingerprint until the gateway acknowledges its durable denial. Then the issuer installs the replacement. This order causes a reconnect gap. Lost acknowledgements are retriable. A concurrent operator revoke retires both generations. Keep the monitored revocation retry job described in the gateway guide.

Android routes the renewal HTTPS request over a validated underlying network during reconnect. iOS uses an ephemeral URL session in the packet tunnel extension. Verify reachability during full-tunnel reconnect on signed devices. If the issuer is offline a valid old pin can still work until revoked or expired. If the old pin was retired but the response was lost, retry before expiration. After expiry, revoke the server record, forget the local profile and issue a fresh invitation. Changing CA, gateway or server pin requires a new enrollment.

## Evidence still required

Run the issuer tests with `python3 -B -m unittest discover -s tools/fortiswire -p 'test_*.py'`. The SSH and internet probes advance the issuer test clock to exercise renewal. The Flutter project's Apple loopback and Android JVM tests use disposable software signing keys. The offline reference test sends an HTTPS request over loopback with a disposable CA and verifies the server identity. The native issuer suite separately exercises the C++23 binary using a simulated gateway. These checks leave live TLS deployment, a real 24-hour rotation, hardware-backed keys, routing through network changes, abuse controls and independent review outstanding.

## Isolated service qualification

The [service images](../tools/fortiswire/service/Dockerfile) separate three roles. Only the edge accepts HTTPS. In qualification all networks are internal and no ports are published. For a deployment keep the issuer on a separate private machine. Never expose issuer SSH on the public web listener or give the web tier access to the gateway management network.

| Role | Required mounts and access |
| --- | --- |
| Edge | nginx listens on 8443 for vpn.fortisnet.io. Supply fullchain.pem and key.pem read-only under /run/tls for UID 10001. Share /run/enrollment read-only with the API. Allow public 443 only via a trusted listener. |
| API | the C++23 API writes web.sock under /run/enrollment (UID 10001, mode 0700 directory). Mount /run/web read-only with issuer.identity (0600) and independently verified issuer.hosts for the private alias issuer. Allow outbound SSH to that issuer only. |
| Issuer | Mount persistent /srv/issuer (UID 10002, 0700) with the issuer configuration, CA and gateway identity from the gateway guide. Supply a root-owned /run/issuer directory (0711) with host (0600) and authorized_keys (0644). The SSH daemon forces the device command even if key options are wrong. Keep operator access on a separate administrative channel. |

The [nginx policy](../tools/fortiswire/service/nginx.conf) bounds body size and request rates and rejects query strings. Use tmpfs for temporary files, preserve the issuer database across restarts and monitor aggregate failures without recording invitations, bodies or tokens. The images are test inputs. Pin and scan deployment images and qualify backup restore and key rotation before release.

From the Node OS checkout with Docker and the [SSH test prerequisites](../tools/fortiswire/README.md), run

```sh
(
  cd tools/fortiswire
  for role in edge api issuer socket; do
    docker build --target "$role" -f service/Dockerfile -t "fortiswire-${role}:qualification" . || exit 1
  done
)
FW_STACK_TEST=1 sh tools/fortiswire/ssh-test.sh "$ARM64_PACKAGE" "$ARM64_ROOT" "$ARM64_IMAGE"
```

The integrated check exercises nginx, the C++23 API, both real restricted SSH hops and the Node OS registry. It tests grant, identical retry, administrative request rejection, body limits, revocation and replay denial. It uses disposable keys. It does not use public DNS, run a mobile client or forward data packets.

## Passwordless enrollment for isolated tests

The same `POST https://vpn.fortisnet.io/api/enroll` endpoint handles discovery, proof and renewal. No Apple, Google or password login is involved. A persistent public key and certificate fingerprint identify a device. This is pseudonymous access.

Automatic admission is disabled unless the operator explicitly sets aside slots in the private issuer's accounts.json. For example, a local fixture can use this configuration.

```json
{"gateway":"127.0.0.1","enrollmentHost":"vpn.fortisnet.io","slots":{"1":"automatic","2":"team"},"automaticSlots":[1]}
```

On the private issuer only, provision `automatic.key` once with 32 random bytes and mode 0600, separate from the certificate authority key. Keep the file and registry in protected storage. Use a fresh test slot. Never expose this policy as unrestricted production VPN access. Anyone who can generate keys can fill the configured slots. Rate limits alone cannot enforce an entitlement.

1. The app posts a JSON object containing only `device`, the Base64 P-256 public key in DER SubjectPublicKeyInfo format. The issuer returns `host`, `slot`, `issuer` and `challenge`. The app verifies the host and the issuer public key pinned in the build.
2. The first challenge uses an eight-byte big-endian Unix timestamp followed by the first 24 bytes of HMAC-SHA256 over `FortisWire automatic v1\n`, timestamp, one-byte slot and device DER. It expires after 600 seconds. No slot is allocated by discovery.
3. The app posts `slot`, `challenge`, `device` and `proof` using the existing enrollment signature. The issuer verifies ownership before committing the slot. If another device claimed it, retry discovery. The signed profile is released only after the gateway acknowledges the grant.
4. Retry a lost response with the same device key. Renewal uses the signed successor challenge. Revoke using the current fingerprint under the automatic account. Revoked slots stay occupied to prevent silent reactivation. Removing automaticSlots stops new admission. Separately revoke active grants when withdrawing access.

To exercise the website route locally, build the four service targets above and the sibling vpn-page image. Repeat the SSH test with `FW_PAGE_IMAGE=fortis-vpn-page:enroll FW_STACK_TEST=1`. This selects the Caddy and Unix socket path with a temporary HTTPS certificate, isolated networks and a disposable issuer. Omit FW_PAGE_IMAGE to test standalone nginx with a private invitation.

### Operator-assisted recovery after expiry

Use this only behind the authenticated account bridge. Default behavior continues to reject expired certificates. For an active, non-revoked automatic slot, verify the account binding and match the current certificate digest to the issuer. The operator can authorize that exact generation by adding a `recoveryFingerprints` object to accounts.json mapping the decimal slot string to its SHA-256 certificate fingerprint. Preserve file ownership and permissions. No signing key or device secret is needed by the operator.

The existing device must prove the same private key over the successor challenge. The issuer accepts the exception only during the first seven days after issuance. The gateway never accepts an expired certificate. After recovery, confirm that the account service and issuer agree on the new certificate and slot, then remove the override. The old fingerprint cannot authorize another rotation. No exception is needed for ordinary renewal during the 18–24 hour window.

### Account-authorized certificate renewal

On a managed automatic slot, an operator can pin the dedicated account renewal
Ed25519 public key as `renewalPublicKey` in the issuer's accounts.json (standard
Base64, 32 raw bytes). The account API holds the corresponding private key.
Update the enrollment API and issuer together before enabling the account signer.
The former accepts the optional signed renewal field, the latter verifies it.
The public client route must still pass through the authenticated account bridge.
The private issuer endpoint must remain restricted to the account host.

The grant covers the exact current certificate fingerprint, slot, device,
successor challenge, device proof and expiry. The issuer accepts at most 60
seconds of remaining validity. It also checks the active slot and its automatic
key mapping, device signature, issuer state and gateway pins. The old certificate
can be expired for more than seven days. It never authorizes tunnel traffic.
Only the signed successor can replace it. Retrying a completed rotation returns
the same profile. A revoked or reused slot cannot issue against the old binding.

With the public key configured, operator fingerprints are ignored for expired
certificates. Without it the existing seven-day manual process still applies.
To roll back, disable the account signer first, remove the issuer pin and restore
the earlier API and issuer binaries. Do not roll back the device registry or
revocation history.
