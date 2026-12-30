# London replacement profile · Stage 3.22

These two files are opt-in inputs for replacement London gateways. Generic
images keep VPN disabled. The monitored pair shares a coordinated admission
budget. Never add the two node budgets when estimating failover capacity.

1. Keep the current pair available. Install a verified Node OS image containing
   the pinned gateway and kernel driver. Check that the gateway and source
   lock both reference FortisWire 32c29a673bc2ccf9321ce9a01ad7bb8b642297fa.
2. Before starting the replacement gateway, install both v1 files as root,
   mode 0644, in /var/lib/fortis/fortiswire. Use the normal enrollment process
   for keys, issuer approvals, monitoring and the 32 listener configuration.
   The eight reserved routes protect existing enrolled devices. Channel 32
   is the monitor. The 256 channels share those listeners.
3. With the capacity controller paused, verify the firewall covers every
   tunnel including fwpoint255. Check that the gateway reports provisioned
   256, initial limit 64, and a connected monitor. A saved limit has precedence.
   At 64 the signed receipt must report 55 application places. Verify the
   tunnel, external DNS and HTTPS, paid and free admission and failover.
4. Once both peers match, update the account pool provisioned_channels to
   256, dedicated_slots to 8 and target_channels to 247. Set the pair policy
   maximum and each qualified limit to the intended tested ceiling. A budget
   of 247 is the maximum with 256 channels, never the initial budget.
   Resume automation and inspect fresh receipts and controller decisions.
5. The guard permits one conditional step of 16. The gateway still checks
   the previous limit, revision, drain state and provisioned maximum. Watch
   CPU, memory, steal, drops, latency, loss, tunnel health and receipts after
   each step. A missing report is unknown. Verify fresh network reports in
   the central dashboard as well as local transport counters. Local counters
   are private and may be unavailable for the first minute.
6. On failure stop growth, drain the affected peer and return to the last
   healthy limit. Restore the previous pair with matching firewall, capacity
   and account settings before retiring a replacement. Keep the original
   hosts until a complete rolling restart and a real phone journey pass.

The isolated signed-binary test changed limits through 256 without load.
It does not predict bandwidth, packet loss or CPU at 256 active clients.
