# London staging runbook

This layout is specific to the London qualification gateway and the isolated
issuer on the VPN host. The timer units in this directory depend on those
container names. The account publisher remains on the separate account host.
Do not install the London chroot hook on images whose native init already
supervises registration.

## Deployment checks

1. Take a consistent SQLite backup and preserve the gateway state and signed
   package. Record each current allocation by slot and state. Never copy a
   signing key into the source tree or to the gateway.
2. Check that Node OS has the character device /dev/fortiswire-gateway and
   the verified fortis-register and fortis-proof binaries. The London boot
   hook at /opt/fw-r2/start validates the signed worker digest and the
   paid-exit configuration. It starts the gateway before registration.
   Confirm UDP 41202 through 41233, default drop, denied private destinations,
   established replies and source NAT for the client address range.
3. Reserve slot 32 on the issuer. The account publisher must supply its
   short-lived signed lease before the client can connect. Check monitor
   certificate validity and the publisher authorization deadline separately.
   On 16 December 2026 the first London authorization was configured to end
   at 00:00 UTC on 9 January 2027. Rotate before then. Removing or expiring
   the authorization stops fresh health reports and withdraws discovery.
4. Run the monitor, then enable fortis-london-health.timer and
   fortis-london-recycle.timer. Confirm a fresh /run/fortiswire-health.json
   on the gateway. With three allocated customer slots the correct count is
   28. The monitor uses a dedicated forced SSH command. Keep the issuer
   management key separate from the receipt key.
5. Check that the chroot gateway configuration and the root-owned copy under
   /var/lib/fortis/fortiswire agree. The root-only marker is
   /etc/fortis/fortiswire.enabled. The London hook runs /opt/fw-r2/register
   under a single-instance lock. Confirm exactly one fortis-register process,
   no legacy discovery agent and HTTP 204 in /var/log/fortis-registration.log.
   Query the directory twice at least ten seconds apart. Compare the returned
   DID against the separately approved DID, never against a fresh untrusted
   network response. Check service.ready, service.checkedAt, service.slots
   and service.availableSlots. The last successful health observation expires
   in 20 seconds.
6. On the Android emulator use a signed-in, enrolled device. Verify the
   address via an independent app with ordinary routing. Disable Wi-Fi to
   exercise cellular routing. With both transports unavailable the VPN
   interface must remain installed. Restore connectivity and verify DNS and
   HTTPS again. A tunnel-only outage while the underlying network is still
   usable provides a separate check for unintended fallback. Disconnect
   explicitly and check that the interface disappears and stays down.

## Rollback boundaries

- Stop advertising and pause new enrollments before a capacity downgrade.
  Keep healthy existing sessions if possible. Remove the registration marker
  and stop both the London wrapper and its agent. Confirm the listing expires.
- London backups are under /opt/fw-r2/rollback32. The former harness used
  an unavailable unlink utility during cleanup. Use rm -f for the verified
  stale PID file only after confirming the old controller and workers exited.
  Restore the earlier listener count only after draining higher slots.
- The VPN host has previous service definitions and a transactionally
  consistent pre-migration backup under /opt/fortis-monitor/rollback.
  An older issuer cannot enforce the retired-key ledger. Keep enrollment
  closed if reverting to that version. Never discard newer revocations.
- On the account host the prior publisher files are in
  /opt/fortis-account/monitor32/rollback. Remove the monitor environment
  drop-in if withdrawing the grant. Restart only the publisher and check
  that customer grants continue advancing before leaving maintenance.

## Two London gateways, 16 December 2026

London 01 uses 138.68.172.190 with a detached state volume. London 02
uses 157.245.44.97 with root-disk state. Both run Node OS v0.9.0.
For new root-only droplets use the single-disk image profile. London 02
was repaired before initial provisioning by preserving the unused state
mount hook with a .rollback suffix. Its original build metadata still
describes a detached volume. Its identity now lives on the root disk.
Migrate that state before enabling a separate disk or replacing the image.

The issuer keeps the signing key on the VPN web host. The backup server
key was generated on London 02. Bind the second relay to 172.29.249.5
on the internal management network and pin the independently verified
host key in both gateway.hosts and health.hosts. Store the second public
server certificate and relay address under backups/IP.pem and backups/IP.ip.
Configure failover.json with the primary, location and backups array.
Keep the account publisher, both monitoring leases and both relays available
throughout a migration. Each relay must be reachable only by the management
network and each gateway restricts its role keys to separate forced commands.

For a previously enrolled Android test device, pool-upgrades.json maps
decimal slot strings to the current client certificate SHA-256 fingerprint.
Enable this only for the intended staging device after a consistent registry
backup. A repeat proof of the current device key can add the configured
backup to an active automatic profile. Both gateways must acknowledge the
grant. Verify unchanged primary, device certificate, slot and renewal
challenge, then remove the authorization file. Existing single-node clients
do not inherit a backup from the public directory. Plan separate migration
for other platforms. Removing the file does not revoke granted access.

The web host uses compose.pool.yaml after compose.london.yaml. The health
timers are fortis-london-health.timer and fortis-london02-health.timer.
The two monitors have different credentials on slot 32. **Renew both before
9 January 2027 00:00 UTC**, when their staging publisher rules expire.
Rotate certificate pins and the staging CA before their individual deadlines.

For rollback, stop new pool enrollment first. Preserve the current issuer
database and revocations. Keep both relay routes and public pins until
existing dual-gateway profiles are migrated or revoked. Stop the affected
health timer to withdraw that exit, verify directory removal and drain
traffic. Disable quality sampling before restoring the previous agent and
receipt binaries from /opt/fw-r2/pool02/prev. The second gateway's original
boot script is in /opt/fw-r2/rollback/vm-start.sh. Removing the VPN enable
marker disables its added boot hook at the next restart. Neither action
requires deleting blockchain state. The publisher rollback script under
/opt/fortis-account/pool02 is for use only after the pool is drained.

### Isolated Android observations

The FortisLab emulator used slot 8 and AEGIS-128L. An independent app
verified DNS and the HTTPS exit on each gateway. A temporary expiring
input rule covered only the emulator's assigned UDP port on one node at
a time. The first successful HTTPS checks finished roughly 13–14 seconds
after blocking London 02 and 8–9 seconds after blocking London 01. Each
direction included a DNS timeout. These are sampling bounds from one
trial per direction, not a service guarantee. The tunnel interface was
present in every sample. This does not constitute a packet-level leak
audit. Both temporary tables were removed. Manual switching also reached
the requested exit. Booting London 02 again preserved its public identity
and restored the gateway, monitor, lease receiver and signed registration.

### Stage 2.9 capacity on the two chroot hosts

On these hosts only, install the static C++23 build of `capacity.cpp` at
`/usr/libexec/fortis/fortiswired` **only if that path is unused**. It accepts
only the capacity command from root and runs the installed gateway inside
its existing chroot. Keep the real worker at `/opt/fw-london/fortiswired`.
This makes the controller and receipt use the supervisor's live registry.
The copy of gateway.conf on the host is for registration. Never copy policy
files between the two paths or install this adapter on a native gateway.

Upgrade London 02 first while London 01 is ready. Save the worker, boot
checks, controller and receipt before replacement. Require zero customer
adapters for the initial restart. Check the signed worker hash, the original
firewall, a single lease receiver and a single registration process. Test
drain with the monitor active, observe zero available slots in a fresh
directory report, restore 32 and resume. Wait for two fresh ready reports
before switching hosts. Restore the saved set together on failure.

### Stage 3.7 expanded London profile

Retain the eight-pin migration build, 32 listeners and monitor on slot 32.
Install the matching capacity adapter so the controller can submit a
revision, current limit and next limit. A fresh 256-channel profile starts
at 64, giving London 55 app places. The maximum is 247. An old saved limit
of 32 remains 32 until explicitly changed.

The existing IPv4 firewall stops at 192.0.2.33. On an offline build host,
compile the extra route renderer and prepare an include for review.

```sh
c++ -std=c++23 -Wall -Wextra -Werror expanded-routes.cpp -o expanded-routes
./expanded-routes 256 > extra-forwarding.nft
```

The include targets London’s eth0, inet fortis forward and ip fw_exit post
chains. Check those names against the staged host. Each number from 32 to
255 is a zero-based interface index. The 224 additions each get a specific
outbound interface/source rule, an established reply rule and source NAT.
Verify fwpoint32 ↔ 192.0.2.34, fwpoint127 ↔ 192.0.2.129,
fwpoint128 ↔ 198.51.100.1 and fwpoint255 ↔ 198.51.100.128.

Review the full candidate in an isolated namespace. Keep the existing
fwpoint input denial and forbidden-destination rules ahead of allows.
Include the file once after the base chains exist and before terminal
drops. Validate the complete candidate with `nft -c -f` and exercise
forwarding, return traffic, spoofed sources and blocked destinations
before release. Syntax validation alone does not qualify NAT or egress.
Keep IPv6 expansion off. No new inbound ports are needed.

Provision the ceiling in the chroot registry under
`/opt/fw-london/var/lib/fortis/fortiswire/app-channels.v1` only after these
checks. The content is the decimal ceiling followed by one newline.
Use the matching account-page Stage 3.7 guide for paired commissioning.
Remove the extra rules only after higher-numbered interfaces have drained.
