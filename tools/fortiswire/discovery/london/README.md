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
