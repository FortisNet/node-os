# Ticketless gateway enrollment · Node OS v0.19.0

## What changes for the operator

Once the issuer and independent probes are configured, create a Droplet from
the approved **gateway** image in an enabled region. Give it a primary public
IPv4 address and let Node OS finish setup, including HTTPS for that address.
Run the following once on the Droplet.

```sh
doas fortis vpn enable
```

The command reads DigitalOcean's primary public IPv4 directly, including on
Droplets without a reserved IP. A reserved IP can move to another machine
and must never become the enrollment address. If metadata is unavailable,
check the metadata route and retry enable. The original v0.19.0 edge image
could fail here with "invalid gateway provisioning data". Use an image
with the primary address fix for a fresh qualification.

This explicitly authorizes FortisNet management of the gateway. A fresh boot
does nothing. An ordinary Node OS disk without the gateway device and binary
cannot enroll. No tag, special hostname, pasted ticket, per-host IP entry,
Mac or personal SSH key on the issuer is needed.

Watch **VPN Admin → Gateways**. Refresh after the next poll. A site using
manual approval also requires an operator to compare the fingerprint with
the local `fortis vpn enrollment` output and click Approve. In automatic
mode no human confirmation is expected. Neither policy publishes a server
before the independent checks pass.

Example with fictional IDs and addresses. An active Droplet 123 in sgp1
starts as an ordinary node. Enabling VPN asks the issuer to consider it.
The issuer associates 123 with 192.0.2.45 and the pinned host key. It
reserves probe 7, creates do-123 as a single-member regional pool and
records Singapore. After activation the probe must reach the internet
through the tunnel and observe 192.0.2.45. An exit of 192.0.2.46 fails.
Another Droplet in that region gets a separate pool and monitor.

## Trust and lifecycle

```text
Enable locally → pending public key on HTTPS health report
    → approved provider account, image, region and public IP
    → fresh HTTPS opt-in → second provider lookup → pinned SSH
    → machine proof and VPN key → pending in VPN Admin
    → independent monitor allocated → approval
    → existing fleet issuer signs and activates
    → external tunnel, DNS, exit and receipt checks
    → active → signed directory → ongoing checks and renewal
```

The poller uses the [DigitalOcean Droplets API](https://docs.digitalocean.com/products/droplets/reference/api/droplets/).
It constructs page numbers locally. A changed total, duplicate ID or premature
empty page stops the scan. It never follows provider-supplied pagination URLs.
Only active instances with a permitted image, configured region and one
public IPv4 can become candidates. The issuer visits the primary IPv4 over
HTTPS using the host trust store and normal IP certificate verification.
No provider credential accompanies that request. A healthy reading must be
less than 90 seconds from issuer time. An absent vpnEnrollment means no
request. The address and image must match the second lookup before pinning.

The public health field contains just the Ed25519 SSH public key payload.
It disappears on the next report after acceptance. Enrollment never uses
an unpinned SSH session. The existing explicit-ticket command remains a
separate path. Never configure a seed ticket for a ticketless host.
The four embedded public keys authorize restricted fleet, certificate,
receipt and capacity commands. The fleet role can administer VPN service,
including activation and disabling. Treat its private key as sensitive.
The gateway private key stays on the gateway. The issuer checks the VPN
public key, region and signed registration evidence with fortis-proof.
A new boot statement must verify against the stored original. A changed
host key or reused address gets no automatic replacement.

The cloud inventory and HTTPS binding are complementary controls. They
do not attest what code is running on a compromised Droplet. Whoever can
create and administer approved images in this team can request membership.
Keep control of image imports, creation rights and the private issuer roles.

## Set up once per environment

1. Use the signed gateway image. Record its numeric custom image ID in
   `image-id`. Do not trust a name or tag. The current configuration has
   one image ID per discovery root. Plan a migration before replacing it.
2. Install the C++23 worker, fortis-proof, curl, the CA bundle, OpenSSH and
   OpenSSL. Production also needs psql. Keep a dedicated read-only provider
   credential in `/etc/fortis-provision/provider.header` as a single
   Authorization Bearer header. Grant read access only to the service
   requiring it. Never put the token on the image or command line.
3. Prepare a private working directory owned by its service user, mode
   0700. Use single-line files. Give each allowed region a city file such
   as `regions/sgp1` containing Singapore. Only ASCII letters, spaces,
   periods and hyphens are accepted. Use an accurate clock on both sides.
4. Install the matching restricted private identities as `fleet` and
   `certificate`. Production also needs `receipt`. Check the public halves
   against orchestrator/managed_gateway.h before release. The candidate
   contains the four public keys of the qualification issuer. For production
   choose dedicated matching production public keys before signing the
   image. Keep the qualification signer isolated. Never copy private keys
   into a release, reuse the test CA or let two pollers own the same host.
5. Enable just the appropriate service timer. The supplied units poll about
   one minute after completion, with jitter. A missing condition skips a
   timer run. Inspect the journal and the age of the last observation.

### Private rehearsal

Use fortis-discover-lab.timer, user fortis-provision, working directory
`/var/lib/fortis-provision/discovery`, policy `qualification`, a dedicated
`ca.key` and `ca.pem`, and the executables under
`/usr/local/libexec/fortis-qualification`. No database or publisher access.
Disable the earlier single-ticket timer for this job. Each numeric directory
is one durable binding. A second tick checks the installed certificate.
Create `123/renew-once` to rehearse drain, quiescence, a new certificate and
recovery. Compare serials and public keys. A complete marker proves the
management path only. Test transport separately before production.

A renewal takes three successful polls. First the certificate guard claims
the drain and the fleet role stops the idle gateway. Next the issuer signs
the existing public key and submits the replacement. Finally the certificate
guard resumes its own drain and the issuer checks status again. A failed
resume keeps the installation pending for retry. If an operator drained
the gateway first, investigate before resuming it. Never delete a drain
marker to force a green result.

For a real tunnel rehearsal, prepare two independent disposable Ed25519
test keys outside the discovery tree. Before activation, place only their
public keys in the job's `lab-monitor.pub`. Write one line containing the
64 lowercase hex digits of the admission public key, one space, then the
64 hex digits of the grants public key. Never reuse production keys.
Without this file a certificate-only rehearsal uses placeholder pins.
Changing pins takes effect on the next installation.

Grant the test monitor certificate through the pinned fleet role. Issue a
short signed slot 32 grant and a matching admission ticket for this IP.
Check the observed exit and DNS through the monitor interface. Withdraw
the grant and require the tunnel to close. Repeat after renewal and reboot.
A monitor certificate alone does not authorize traffic. Keep this exercise
isolated from the app directory and customer account service.

### Production integration

Use fortis-discover.timer, user fortis-fleet, working directory
`/var/lib/fortis-fleet/discovery`, policy `manual` initially, then `auto`
after qualifying the site. This is an issuer setting. VPN Admin can approve
individual pending gateways, drain and retire them. The web role cannot
change the discovery policy or assign itself signing authority.

Apply account-page schema.sql, deploy/fleet-issuer.sql and
deploy/free-operator.sql before updating the operator service. Provide
PostgreSQL connection settings for the restricted issuer through
/etc/fortis-fleet/provision.env. Install the worker as
/usr/local/libexec/fortis-gateway-provision and fortis-proof in
/usr/local/libexec. The systemd definitions are templates for installation
on the issuer. They are never installed on the guest.

Start from the site's existing fleet configuration. Preserve every static
host, default leaf, monitor, rollout handler and SSH pin. Insert each token
below exactly once before the closing bracket or brace of the indicated
collection. Do not insert a comma before a token. The worker adds it when
the existing collection is nonempty.

| Input | Collection | Token | Generated file |
| --- | --- | --- | --- |
| inventory.template | hosts array | @MANAGED_HOSTS@ | inventory.json |
| site.template | machines array | @MANAGED_MACHINES@ | site.json |
| rollout.template | hosts object | @MANAGED_ACTIONS@ | rollout.json |

Point the existing fleet service at the generated inventory, set FLEET_SITE
and FLEET_ROLLOUT to the corresponding absolute files, and set inventory
state to the discovery root's state directory. Include the numeric job
directories' ssh.conf files in the reconciler SSH configuration and
receipt.conf in the site SSH configuration. Use absolute Include patterns
such as `/var/lib/fortis-fleet/discovery/[0-9]*/ssh.conf`. Keep the private
tree restricted. Where health checks use a separate account, distribute
only the receipt and probe configuration it needs through the site's
trusted rollout process. Never grant a probe the fleet or CA key.

Prepare reusable capacity in advance. For each independent probe number N
provide a pinned SSH alias probe-N and a dedicated client certificate for
client.test signed by the relevant gateway CA. The probe holds the private
key. Place its public PEM at clients/N.pem and put the lowercase SHA-256
digest of the DER certificate, a space and the authorization end in Unix
seconds in monitors/N. Use a unique digest and an end no later than the
actual certificate expiry. Allow more than one hour of remaining validity.
Keep only numbered files in monitors. Renew before the earliest deadline.
An assignment belongs permanently to that Droplet until reviewed cleanup.

actions.template is one trusted JSON object containing the site's monitor,
quiesce and revoke argument arrays. The only substitutions are @ID@, @IP@
and @SLOT@. For example, the initial monitor action can use this array.

```json
["/usr/local/libexec/fortis-gateway-provision","install-monitor","/var/lib/fortis-fleet/discovery/@ID@"]
```

The worker ignores the rollout payload for target selection. It checks the
stored binding, configured client digest and pinned SSH. The guest builds
only a slot 32 grant. FortisWire independently verifies the certificate
chain, client purpose, name and slot occupancy. A different occupied pin
requires the certificate rotation procedure. The independent probe still
needs the assigned destination and regular health scheduling. Configure
the trusted site rollout to connect probe-N to the assigned host, start the
existing per-IP health timer, and handle quiesce and revoke. Test the site
adapter before enabling automatic approval. The worker does not install
external probe agents or replace the production publication service.

## Failure handling and rollback

- No request after enable. Check the signed gateway disk, metadata,
  registration identity, SSH public key, primary IPv4 HTTPS certificate,
  port 443, image ID and region. Retry enable after restoring prerequisites.
- Preparing monitor. Check slot availability, credential validity, template
  syntax and probe configuration. The gateway remains pending. The next
  successful poll can finish the same job. A stale observation older than
  ten minutes also blocks manual approval.
- Approved but absent from the app. Check the independent exit probe,
  DNS, signed receipts, service rollout and publisher. Never mark the peer
  active by hand. The certificate lifetime is the shorter of CA and leaf.
  The dashboard warns below 45 days. The production fleet reconciler
  handles leaf renewal below 30 days. Keep root rotation separately managed.
- Interrupted acceptance. Retry with the existing pin. Back up the private
  state, original enrollment, known_hosts, assigned slots and service
  configuration. Never delete a pin just to make a retry succeed.
- A powered-off Droplet is still in the cloud list. The retirement path
  requires another known peer, repeated absence over an hour, a direct
  provider 404 and no recent observation or receipt. Active peers drain
  first. Database lease guards still apply. See the independent witness option below.
- To stop intake, stop the discovery timer. This also pauses issuer-side
  status refresh. Leave fleet health and renewal running. To roll back a
  gateway, drain it in Admin, confirm sessions ended, retire and verify
  removal from publication before local disable or destruction. Retain
  the binding for audit. A local disable removes managed SSH roles.

## Evidence required before signing off

Run the disposable controller, guard, OpenSSH, proof, PostgreSQL and account
tests. Rehearse a real approved-image boot with the isolated issuer, then a
second boot, certificate replacement, wrong-image refusal and a real probe.
Verify that no early public directory entry appears. In the production
rehearsal confirm the intended exit and DNS, monitor delivery, drain,
retirement and continued service on existing gateways. None of the local
fixtures is evidence that a public Droplet passed these checks.

## Stage 3.32 · Replacement after deletion

Apply the matching account-page schema and fleet-issuer grants first.
Run discovery and site reconciliation serially against one state directory.
For a fleet of one, put the numeric Droplet ID of the always-on issuer
in the discovery directory's `provider-anchor` file. This is a separate
machine belonging to the same provider team. If configured, it must be
in the complete listing for removal to proceed. If omitted, a second
bound gateway must remain. A missing witness stops automatic retirement.
In isolated qualification the same deletion checks archive the local
job without database access. Keep old job directories and monitor
assignments intact. A retired ID cannot be restarted as a new gateway.

Example. At 10:00 an opted-in managed gateway disappears. After 11:00,
a second complete inventory and a direct 404 can begin the drain when
observations and receipts are stale. The next successful poll can retire
it once leases have expired. Site reconciliation revokes its delivery
and publishes withdrawal even if SSH is gone. At 12:00 a newly created
Droplet can request enrollment at the same IP. Discovery pins the new
SSH key and checks the new machine ID and VPN public key independently.
The database waits for the prior withdrawal, preserves the old history
and starts a pending generation with a higher revision. A fresh monitor
slot and the usual approval, grant, tunnel and exit checks are required.
At a different IP the new job can begin immediately. Neither path waits
for history to expire. A stopped Droplet or a reused disk with the old
keys is not a fresh replacement. Default and legacy static members need
an operator to migrate their bindings.

Run test_issuer.py with the compiled worker and the matching account-page
checkout. It creates a disposable PostgreSQL cluster. test_qualification.py
exercises isolated archival with a real proof verifier and simulated cloud.

## Production management keys

The production disk uses a dedicated set of four Ed25519 public keys.
Qualification disks through v0.19.1 use different keys. Do not point
production discovery at those disks or replace their authorized keys
in place. A fresh image and local opt-in are required. Order matters.
The four roles are fleet, certificate, receipt and capacity. Each role
has its own forced command. No operator login or VPN signing key belongs
in the image. Provision the matching private keys on the issuer using
separate encrypted systemd credentials. Compare all four public keys
with the build before permitting the numeric cloud image ID. Exercise
the managed consent test and a real tunnel before publication.
