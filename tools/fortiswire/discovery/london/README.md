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
   Both were renewed on 29 December 2026. The authorization ends at 02:49 UTC
   on 28 April 2027. Rotate before then. Removing or expiring the
   authorization stops fresh health reports and withdraws discovery. Read the
   date in force from `VPN_MONITOR` in the environment of the running
   publisher. The last systemd drop-in wins and older ones keep earlier dates.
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
28 April 2027 02:49 UTC**, when their staging publisher rules expire. The
monitor certificates and the server certificates of both gateways end at
02:50 UTC the same day, so rotate them together. No timer does this.
The product device CA ends on 18 December 2027 and the staging CA on
28 December 2029. Rotate certificate pins and both CAs before then.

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

The old chroot firewall used one source range through 192.0.2.33. Replace
its entire startup ruleset generator with the signed static build of
`expanded-routes.cpp`. Run the generator as root from /opt/fw-london after
writing the gateway configuration, passing the expected local IPv4 address.
It validates the address, 32 roaming listeners and optional ceiling. Save
the output to start.nft, check it with `nft -c -f start.nft`, then load it
in one transaction before launching the gateway. Never append to an older
policy. On shutdown the existing hook removes the fw-london-test handles
and its fw_exit table. The host firewall and SSH service stay in place.

The native and chroot profiles share the same interface/address pairs,
public roaming limits and internet egress policy. Verify approved DNS,
private destination denial, spoofed sources, NAT and established returns.
The chroot has per-interface forwarding. Keep global forwarding disabled.
Stage the ceiling in the chroot registry only after qualification. An absent
file preserves 32. A change to the ceiling requires a rolling restart.

### Stage 3.8 controller access

The dedicated controller key has a different purpose from the operator and
monitor keys. A restricted SSH entry pins its source address and forces
`/usr/bin/doas -n /usr/libexec/fortis/channel-guard`. Keep authorized_keys
root-owned. Use a separate key created on the controller host. Never give
that key a shell, port forwarding or unrestricted doas access. The doas
rule for the London fortis account accepts only the root-owned guard with
zero arguments and preserves SSH_ORIGINAL_COMMAND alone as input.

Build channel-guard.cpp statically for x86_64 using C++23. Run --self-test,
sign locally and verify the digest before installing root-owned, mode 0700.
The guard recognizes the exact account controller probe. It reads a fixed
set of counters and invokes the capacity adapter without interpreting shell
input. Keep the probe in sync with account-page/src/channel-metrics.ts.

On 29 December 2026 both hosts ran the same guard, SHA-256
`d137658be5e0689b5a8ac2439762be92eb503e5febfc8254b6e2e6e62ec3cf03`. Alpine 3.24
with GCC 15.2.0 on x86-64 rebuilt that exact file from the source here:

```sh
g++ -std=c++23 -O2 -static -s channel-guard.cpp -o channel-guard
```

Another compiler or C library version gives a different hash.

The only write is a compare-and-set resize. For example, given revision 20
and limit 48, revision 20 can request 32 or 64. A replay after the first
write fails. The guard rejects jumps, limits over 64, extra arguments and
noncanonical numbers. The worker rejects stale revisions and drains. The
guard's ceiling also limits a misconfigured controller. Raising this ceiling
requires another qualification and a reviewed release.

Before manual maintenance, stop fortis-channels.service on the controller.
Keep the previous channel policy and revision. Wait for zero customer
adapters on the drained host before changing the provisioned ceiling.
Never copy capacity.v1 from another host. Resume only after the monitor,
firewall and new publisher receipts agree. Recheck both peers and restart
the controller in observation mode after a partial write.

### Move to the native gateway

**Both hosts moved on 29 December 2026**, London 02 first. The TCP accelerator needs the native gateway
that PID 1 supervises. A published disk image is the wrong way to get it on
these hosts:

- Its gateway reserves three dedicated channels. With a customer in slots 4
  to 8 it refuses the whole access list with `app slot collision`.
- Replacing the disk erases the registry with its revocations and, on
  London 02, the node identity.

[native-layout.sh](native-layout.sh) moves a host in place. It adds a boot
entry with the new PID 1 and leaves every old program where it is. The new
programs are bind mounts that a boot of the old entry does not make. Both
layouts use the registry in the chroot, so grants, revocations and the saved
limit survive a move in either direction.

Move London 02 first while London 01 is ready, then London 01.

1. Build and sign the package with `profile=london`
   ([signing](../../../../docs/release-signing.md#signing-the-fortiswire-gateway)).
   Verify `SHA256SUMS.sig` with `image/release-public.pem` and compare the
   manifest hash with the approved run.
2. Stop `fortis-channels.service` on the controller, drain the host and wait
   for zero customers.
3. Copy the package to `/opt/fw-native`, owned by root with mode 0700. Make
   `fortis-init`, `fortiswired` and `fortis-receipt` executable. Run
   `sh /opt/fw-native/layout install /opt/fw-stage37-46794b6`. The directory
   is the installed release whose lease receiver stays in use. Nothing
   changes until the next boot.
4. Run `layout arm` and restart. This boot is a trial. It selects the old
   entry again before anything else, so a power cycle returns to the old
   layout, and after 15 minutes without `accept` the host restarts into it.
5. Check `layout status`, the node, `fortis vpn status`, two fresh ready
   reports in the directory, one `fortiswired --accelerate` process, the lease
   receiver and a real customer connection. Then run `layout accept`, resume
   the host and start the controller.
6. To go back at any time, drain, run `layout rollback` and restart.

London 01 keeps its state on a separate volume. The native layout mounts the
registry inside it, so PID 1 cannot unmount the volume when the host restarts.
It writes all data out first, and ext4 replays its journal on the next boot.
A restart of London 01 on 29 December 2026 confirmed this: it was back after
23 seconds, and the node identity, registry and revocations were unchanged. A
sudden power loss has not been tested on it.

A kernel or PID 1 that fails before the startup script runs cannot undo the
trial. Select the first boot entry in the provider console then.

**Upgrade the package.** A newer London package takes the place of the installed
one. The lease receiver, the registry and the saved boot files stay.

1. Verify the package as in step 1 above. Copy it to `/opt/fw-native.next`, owned
   by root with mode 0700.
2. Stop `fortis-channels.service` on the controller, drain the host and wait for
   zero customers.
3. Run `sh /opt/fw-native.next/layout upgrade`. It checks both packages and
   renames the directories. The running gateway is not touched. From here until
   the next step every boot is the old chroot layout.
4. Run `sh /opt/fw-native/layout arm`, restart, check the host and run `accept`,
   as in steps 4 and 5 above. Resume the host and start the controller.
5. If the trial fails, the host returns to the chroot layout. Run
   `sh /opt/fw-native/layout undo`, then `arm`, restart and `accept`, to go back
   to the package from before. It is kept in `/opt/fw-native.before`. Remove that
   directory only when the upgrade has proved itself.

Packages built after 29 December 2026 also load the accelerator's rules while it
is off, so it can be turned on without a gateway restart. They bring the
registration agent of node `0.0.11`, which sends the measurements to the
directory, and add `psi=1` to the native boot entry for the pressure fields.
[The layout test](../../native-layout-test.sh) covers the upgrade with stand-ins
for the programs. Rehearse it in a virtual machine with the signed package before
the first host.

**Host program.** The gateway package does not contain the host program or the
`fortis` command. Both hosts run them from Node OS `v0.14.0` since 29 December
2026. `v0.13.0` added `fortis vpn accelerator` and `v0.14.0` the
[measurements](../../../../docs/observability.md). To update them again:

1. Download the x86-64 orchestrator archive of the release, check it with
   `gh attestation verify` and compare `native-controller` with
   `controller.manifest`. Take `image/files/fortis` from the same tag.
2. Check what changed between the installed version and the new one. This way
   replaces only these two files, so a release that also changes the key
   service, the sandbox or PID 1 needs more.
3. Stop `fortis-channels.service` on the controller. If it keeps running
   during a restart, it sees a changed configuration, reports
   `operator-review` and makes no more capacity changes until it is restarted.
4. Start with London 02 while London 01 is ready. Keep a copy of
   `/usr/libexec/fortis/native-controller` and, if it changed,
   `/usr/sbin/fortis`. Write each new file next to the old one and rename it
   into place. The gateway and the node keep running, and the running
   supervisor stays on the old program until the host restarts.
5. With zero customers, restart the host. Check the node, the health report,
   `fortis vpn accelerator status` and that the identity and registry are
   unchanged. `/run/fortis-observations/recorder-health.json` must show
   `"trusted":1` and no errors. It is refreshed once a minute.
6. Repeat steps 4 and 5 on London 01, then start the controller. Its journal
   must show decisions again, not only a running service.

To go back, put the saved files back the same way and restart the host with the
controller stopped.

The update to `v0.14.0` followed these steps. London 02 was healthy 32 seconds
after its restart and London 01 after 34, with identity, registry and
revocations unchanged. The update to `v0.13.0` earlier that day did not stop the
controller, which then stopped making changes. Going back was tested only on
copies of the files.

Two parts of the measurements are missing on these hosts. The registration agent
from the gateway package is older and does not send the summary to the
directory. The boot entries lack `psi=1`, so the pressure fields stay empty.

**Rehearsed on 29 December 2026** in an x86-64 virtual machine with the system
files of London 02, throwaway keys and an unsigned build of FortisWire
`c6331422`. Before, during and after the move the monitor, a customer in
slot 7 and an app customer connected and downloaded 20 MB intact, private
addresses stayed blocked and a health report was accepted. Revocations made in
either layout held in the other. A gateway crash, the accelerator switch, a
power cut, the timeout, `accept` and `rollback` behaved as described. The lease
receiver took its files from the package then. It now comes from the installed
release, which only [the layout test](../../native-layout-test.sh) covers, so
repeat the rehearsal with the signed package. The machine had no node data and
no route to the account service, and says nothing about speed.
