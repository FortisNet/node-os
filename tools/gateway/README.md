# Managed regional gateways

For v0.19.0 use [ticketless DigitalOcean enrollment](TICKETLESS.md).
The instructions below describe the separate explicit-ticket path.

## Node OS v0.18.0

Stage 3.29 automates the handoff from a trusted droplet creation job to
the existing regional fleet. A gateway image contains no fleet password,
private issuer key, cloud token, fixed address or hard-coded region.

## What happens on first boot

Imagine adding a gateway named `sg-a`. The operator has already assigned a
pool, reserved a monitor and authorized this site. The provisioning system
generates a fresh ticket before creating the droplet. It passes that ticket
as user data and gives the issuer the new droplet ID. There is no interactive
login to the guest.

1. The image reads the existing DigitalOcean or NoCloud seed. On a gateway
   image, the native controller consumes `FORTIS_VPN_TICKET` before building
   the node environment. It creates four forced SSH commands and a root-only
   ticket. It removes the local first-boot configuration after committing
   host configuration. A normal boot skips this step. A machine with only
   the tag stays off.
2. The issuer queries the [DigitalOcean Droplets API](https://docs.digitalocean.com/products/droplets/reference/api/droplets/)
   with a read-only token. The ID, image ID, name, active status, region slug,
   vpn tag and exactly one public IPv4 must match. A later address change
   stops this job. The service never follows a URL supplied by a node.
3. The first SSH request can fetch only a public claim. At this point the
   host is untrusted. It supplies its public Ed25519 host key and a MAC
   covering that key, IP, deadline and all four role keys. The issuer checks
   the MAC against its private ticket and atomically creates a host pin.
   All further SSH actions require that pin. The first response cannot
   select a command, destination, path or port.
4. The pinned accept command consumes the ticket. The guest runs the
   normal enable path, creates its own VPN key and returns its enrollment.
   A lost response can be retried without enabling again after completion.
   The issuer freezes the fingerprint and writes a private SSH alias file.
5. The ordinary fleet reconciler validates the enrollment and creates a
   pending row. On a later tick, the job may advance only the matching
   IP and fingerprint at pending revision 1. A different identity stays
   pending. Admin drain and retirement remain authoritative.
6. The existing issuer signs the leaf. The node checks the key, certificate
   and identity before committing the enable marker. PID 1 applies firewall
   rules before starting the gateway. The site adapter must establish the
   canary, verify the tunnel, DNS and expected exit, then obtain a fresh
   synchronized grant with capacity before public activation. Approval
   alone is insufficient. Use VPN Admin to inspect the fleet state.
7. A completed job becomes a monitor. It checks the provider record and
   queries the installed gateway and CA lifetime using the certificate key.
   This is separate from real traffic probes. A valid leaf does not prove
   that the gateway can forward traffic.

## Issuer installation

Use the existing isolated Linux issuer. The account service must already
have its regional fleet schema, inventory, site adapter, signer, health
probes, publisher and admin installed. Keep one writer for each pool.
Build from a verified checkout with C++23 and the repository's pinned crypto
dependency. The guest image only needs its native controller.

```sh
make build/fortis-gateway-provision
install -m 0755 build/fortis-gateway-provision /usr/local/libexec/
install -m 0644 tools/gateway/fortis-provision@.* /etc/systemd/system/
systemctl daemon-reload
```

The issuer needs OpenSSH, curl, psql and a working CA bundle. Configure
the following once.

- Put one authorization header for a read-only DigitalOcean account in
  `/etc/fortis-fleet/provider.header`. Allow only root and the service
  identity to read it. Keep the header out of command arguments.
- Put libpq settings in `/etc/fortis-fleet/provision.env`. Use PGHOST,
  PGDATABASE, PGUSER, PGCONNECT_TIMEOUT and a protected PGPASSFILE or
  peer authentication. The account deployment's fortis_fleet_issuer
  role has the required SELECT and UPDATE(state) rights. Do not run
  this job as the API, an admin login or a database superuser.
- Include `/var/lib/fortis-fleet/jobs/*/ssh.conf` before general Host
  rules in the fleet's private sshConfig. Reserve each alias once.
  No shared wildcard SSH key should grant unrestricted shell access.
- Route failed units and missing health checks to the operator's alert
  destination. A systemd failure by itself writes only to the journal.

## The droplet creation contract

Use a new directory such as `/var/lib/fortis-fleet/jobs/sg-a`, mode 0700,
owned by fortis-fleet. Never clone an enrolled disk. Prepare four distinct
Ed25519 public keys named fleet.pub, certificate.pub, receipt.pub and
capacity.pub. The corresponding private keys stay with the fleet worker,
certificate monitor, receipt sender and capacity controller respectively.
The worker needs only the first two private files, named fleet and certificate.
Use separate role keys from the operator's normal SSH key.

As the service user, in that directory, generate the seed once.

```sh
umask 077
/usr/local/libexec/fortis-gateway-provision mint > user-data
```

Pass this file unchanged to the creation system as private user data.
Select the gateway-capable disk, operator SSH key and `vpn` tag. Protect
the cloud account, metadata access, seed and provisioning state. User data
can remain available from the provider. The ticket is valid for one hour
and is never a permanent credential. Delete the staging copy once the
provider has accepted it. Do not print it, embed it in an image or store
it in source control.

The creation system must write one line to `droplet` after creation. The
four columns are numeric droplet ID, alias, region slug and numeric custom
image ID. Example values below are fictitious.

```text
12345678 sg-a sgp1 98765432
```

Configure the matching regional host in account-page's inventory.json
with its public IPv4, interface eth0, non-default pool, member, country,
region and city. Configure the matching site machine, independent probe,
slot 32 monitor certificate and expiry, receipt SSH alias and rollout hooks
for monitor, quiesce and revoke. Use the verified known_hosts entry for
each remote role. Copy only that public entry to the probe and capacity
services through the trusted deployment system. The service directory and
role secrets must remain private. Do not share the entire jobs directory.

Enable the following units through the deployment system. Substitute the
real gateway address in the health instance.

```sh
systemctl enable --now fortis-provision@sg-a.timer fortis-fleet.timer
systemctl enable --now fortis-fleet-health@192.0.2.71.timer
journalctl -u fortis-provision@sg-a.service -u fortis-fleet.service
```

The initial approval can span several minutes. Until the pending row
exists the service returns incomplete and the timer retries. A missing
inventory, health alias or site hook requires deployment configuration.
This release does not create billable resources, generate site-specific
canary credentials, edit the Terraform state, or infer policy from a tag.

## Renewal, monitoring and retirement

Use `doas fortis vpn lifecycle` locally. A machine can report pending,
offline, current, renewal_due, expired or invalid. The value is whole days
remaining on the earlier of the leaf and CA. The check verifies dates,
the issuer signature, CA roles and server name. It returns no private
material. Check `fortis vpn status` and the independent probes as well.

| Example | Expected response |
| --- | --- |
| 44 days left | Renewal due warning. The regular regional issuer still rotates below 30 days. |
| 13 days left | Provisioning monitor exits unsuccessfully. Inspect signing and the CA lifetime urgently. |
| Monitor certificate is expiring | Rotate the canary credential through the site owner. Its lifetime is tracked separately. |
| Reply lost after pinning | Retry the pinned command. Never overwrite known_hosts automatically. |
| Ticket expires before first approval | Reject the job. Inspect any pending registration, retire it when appropriate and provision a fresh seed. |
| Device reboots after activation | Persistent pin and request remain. Fleet reconciliation checks the identity continuity proof. |
| Site is down | Stop advertising fresh health. A network failure is insufficient evidence to permanently retire a machine. |
| Droplet destroyed or address reused | Provider validation or SSH pinning fails. Retire through VPN Admin after outstanding leases drain. Stop that instance timer and revoke its role keys. |

The existing fleet reconciler owns automatic regional renewal. It serializes
rotation per pool, drains and quiesces through the site hook, installs the
replacement and repeats qualification. The bundled certificate guard also
supports the older three-certificate installation scheme when a dedicated
monitor pin exists. Never run the legacy writer and the regional writer
against the same gateway. Root trust changes still require the established
signed trust publication procedure.

## Qualification and rollback

- Run the native controller tests and the existing certificate fixture.
  In an empty disposable Linux verification container only, build
  `build/native-controller` and `build/fortis-gateway-provision`, then run
  `FORTIS_DISPOSABLE_GATEWAY=1 python3 -B tools/gateway/test_provision.py`.
  The test installs fake host files in that container. Cloud, SSH transport
  and psql are fixtures. The controller and provisioning executable are real.
- In another disposable container with only loopback networking, OpenSSH
  server and client, doas, OpenSSL, useradd and Python, mount the checkout
  read-only. Run
  `FORTIS_DISPOSABLE_GATEWAY=1 python3 -B tools/gateway/test_ssh.py`.
  This starts a real sshd on localhost, checks the packaged forced commands
  through doas and rejects a changed host key. The provider, database and
  tunnel worker remain fixtures in that test.
- As an unprivileged user with a local PostgreSQL toolchain, run
  `python3 -B tools/gateway/test_issuer.py build/fortis-gateway-provision ../account-page`.
  This creates a disposable Unix-socket-only database, checks the real role
  and trigger, and parses the generated SSH configuration with OpenSSH.
- Before tagging, require both architecture gates and a booted gateway disk.
  Verify the default VPN-off case and a managed disposable machine. Check
  that forced keys cannot open a shell, the canary traverses the tunnel,
  renewal and restart preserve identity, and a missing monitor prevents
  publication. Exercise drain and removal before replacing a serving node.
- To stop provisioning, disable that job timer first. Drain through VPN
  Admin, wait for active leases, retire and verify withdrawal before deleting
  the droplet. Keep the prior signed image and an independently healthy peer.
  Never reuse an old ticket or replace a pin to force recovery.

## Private droplet qualification before public onboarding

The issuer-only `qualify` mode works with a v0.18.0 guest. It has its own
account, service, timer, job directory and test CA. It never queries or
updates the account database, production signing keys, publisher or fleet
catalogue. Keep the existing production renewal writer in place.

The service runs as fortis-provision in /var/lib/fortis-provision/canary.
Install the reviewed provision and fortis-proof executables in
/usr/local/libexec/fortis-qualification. The latter needs verify-reboot
support. Give the job four distinct role public keys, only the fleet and
certificate SSH private keys, and a dedicated P-256 qualification CA
(ca.key and ca.pem). Keep monitor and capacity secrets outside this job.
The test CA has no production authority. Replace the test profile before
public onboarding.

1. Set up the read-only provider header at /etc/fortis-provision/provider.header
   with root ownership and group-read permission for fortis-provision.
2. Mint once in the job directory as the service user. Transfer stdout
   directly to a private user-data file. Do not send its contents to logs.
   Supply that file at creation with the vpn tag and a normal operator key.
   The first pinned accept must finish within one hour of minting.
3. From the trusted creation record, write the city to city, then atomically
   install the four-column droplet file described above. Keep both files
   private. The timer requires the provider header, droplet, city and either
   a ticket or an existing binding. A skipped condition means waiting.
4. Inspect fortis-qualification.service in the journal. The first connection
   verifies the cloud record and binds the SSH host. The proof verifier
   checks the signed device evidence. After reboot it compares both
   statements and all machine and runtime keys. Only the activation
   fingerprint can change. A different VPN key is refused.
5. The test leaf is valid for 120 days. The guest checks the key and issuer
   before enabling the gateway. A separate tick checks the installed lifetime
   and status through the restricted certificate key. The complete marker
   means the gateway responded. It does not prove DNS or internet access.
6. Below 45 days the worker drains, requests quiescence, waits a tick, issues
   a new leaf and checks the next status. For a rehearsal, create renew-once
   in the job directory after initial success. The marker clears on successful
   recovery. Compare the old and new serial numbers and VPN public keys.
   An operator drain, unexpected stop or missing proof needs investigation.
7. For an independent tunnel check, verify the host against the pinned key
   and use the authorized operator connection to install the dedicated
   slot 32 monitor grant. The v0.18.0 forced commands intentionally lack
   general grant administration. Use the isolated monitor client to test
   the expected exit, DNS and reconnect after rotation. Do not add this
   gateway to the production publisher or count it as customer capacity.

Disable fortis-qualification.timer before retiring the lab. Never reuse a
bound job or activate its test CA on a production gateway. A new droplet
needs fresh files and a new ticket.

Run tools/gateway/test_qualification.py with the issuer binary, matching
Linux x86-64 fortis-proof executable and saved public enrollment as arguments.
The test uses an offline disposable container, real device proof and test
certificates. SSH and cloud replies are simulated.
