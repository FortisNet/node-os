# Signed service registration

Use the [C++23 Node agent](https://github.com/FortisNet/node/tree/main/service-registration)
to advertise a managed VPN gateway. Stop the legacy discovery process before
migration. Approve the DID and public identity through a trusted channel.

## Health and leases

1. Build the Linux monitoring client with a C++23 compiler, nlohmann/json,
   OpenSSL and libcurl built with c-ares. Run
   `c++ -std=c++23 -O2 monitor.cpp -lcrypto -lcurl -o monitor` and
   `./monitor --self-test`. On a separately enrolled monitor with a reserved
   slot run `./monitor fwpoint0 EXPECTED_PUBLIC_IPV4` every ten seconds.
   Both HTTPS and the DNS resolver at 1.1.1.1 must bind to this TUN.
   Unsupported binding, an unexpected address, or a stale response fails
   the probe. The seven-second deadline covers both requests.
2. On the issuer run `/opt/fortis/health EXPECTED_EXIT CANARY_ADMIN_IP GATEWAY_ADMIN_IP`
   in the private issuer directory every ten seconds without overlapping.
   The C++23 binary reads accounts.json and counts unassigned slots in
   registry.sqlite3 read-only. Revoked slots stay reserved unless the issuer recycling policy below is enabled.
3. Provision independent SSH keys canary.identity and receipt.identity
   in the issuer state directory with mode 0600. Pin the two management
   hosts in health.hosts after independent verification. Restrict each
   monitor account key with `restrict,command="..."` to exactly one command.
   On the client force the canary invocation from step 1. On the gateway
   build `c++ -std=c++23 -O2 -static -s receipt.cpp -o fortis-receipt`,
   run `./fortis-receipt --self-test`, install it as root and force
   `doas -n /usr/local/libexec/fortis-receipt EXPECTED_EXIT eth0`
   with permission only for that exact root-owned binary and fixed arguments.
   Substitute the actual interface and exit address. The issuer sends the
   original timestamp, address and free count over stdin. The receiver checks
   the service, forwarding on both interfaces, default drop policy and NAT
   and atomically publishes /run/fortiswire-health.json. Failures leave
   previous results to expire. This samples one slot. It cannot certify
   every slot or every rule. No public monitoring endpoint is required.
4. Start registration with the verified package and configuration. A stale
   or missing receipt removes the listing within 20 seconds. A full node
   may serve existing reservations. Keep clocks synchronized.

On the gateway run `./monitor --leases` as root to receive the signed access
list from the account service. It acknowledges a list only after
`/usr/libexec/fortis/fortiswired --leases` accepts it. The images do not
install or start this receiver yet.

For rollback disable advertising before reverting either binary. Preserve
issuer reservations and revocations.

## Paid gateway with a dedicated monitor

The signed directory entry uses the verified Node agent and a pinned DID.
The agent signs the same record with ML-DSA-87, SQIsign-V and secp256k1.
Run only one agent. Remove the legacy directory override, preserve the
approved public identity and use the registration service provided by init.
An HTTP 204 acknowledges the update. Check for increasing timestamps and
a matching DID on GET /api/nodes with X-Fortis-Details set to 1.

A full gateway has 32 UDP listeners from 41202 through 41233.
Each slot is bound to a distinct device certificate. Slot 32 is the
monitor, with gateway TUN fwpoint31 and client address 192.0.2.33.
The issuer must set monitorSlot to 32 and list only 1 through 31 in
automaticSlots and the automatic account map. The advertised free count
is the number of unallocated customer slots. A disconnected device with
a valid reservation continues to occupy its slot. The count is independent
of CPU load and does not predict throughput.

The optional `connectedClients` health field counts the shared gateway's
up, point-to-point `fwpoint0` through `fwpoint31` interfaces, excluding
the configured monitor. Each admitted slot owns one temporary interface.
Multiple addresses and rekeys on that interface count once. Standbys count
on each gateway where they hold a tunnel. Cleanup can lag a lost connection.
This is a snapshot of tunnel occupancy, independent of assigned slots.
If the interface list or monitor is missing, the field is omitted.

Upgrade the directory and then the Node registration agent before enabling
the new receipt producer. Older strict decoders can reject the extended
record. Roll back in reverse order and allow the previous receipt to expire.

Build the monitor image from tools/fortiswire with
`docker build -f discovery/Dockerfile -t fortis-monitor:renew32 .`.
Build fortis-link from the corresponding FortisWire revision. Use a
dedicated client certificate signed by the gateway CA with clientAuth
and DNS SAN client.test. Keep its private key in the monitor directory.
Pin the DER SHA-256 fingerprint with the authenticated gateway management
command for slot 32. Configure the same fingerprint and a bounded expiry
in the account publisher. Verify the signed lease reaches the gateway.

The [units](units/) run the health check for each gateway and the slot
recycling. Name the monitor container `fortis-monitor-GATEWAY_IPV4`. In
`/etc/fortis-gateway-health` create `GATEWAY_IPV4.env` with `ISSUER`, the name
of the issuer container, and `RELAY`, the management address for the receipt.
Create `issuer.env` with `ISSUER`. Then enable
`fortis-gateway-health@GATEWAY_IPV4.timer` and `fortis-slot-recycle.timer`.
The monitor container uses a separate bridge namespace and must run as PID 1.
Mount only client.key, client.pem, ca.pem and server.pem under /identity.
Never mount issuer keys, a host network namespace or a Docker socket there.

```sh
docker run -d --name fortis-monitor-GATEWAY_IPV4 --restart unless-stopped --read-only --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun --security-opt no-new-privileges --pids-limit 12 --memory 48m -v /opt/fortis-monitor/private:/identity:ro -v /opt/fortis-monitor/fortis-link:/bin/fortis-link:ro fortis-monitor:renew32 GATEWAY_IPV4
```

The client supervises a nonpersistent TUN and requests a clean close after
210 seconds. The restart policy starts the next session. The health timer
binds DNS and HTTPS to that TUN every six seconds. The issuer receives the
bounded result over stdin, counts free slots and forwards a receipt over
pinned SSH. In this mode the relay uses the fortis user with a dedicated
key restricted to the receipt command and a fixed source IP. The forced
command ends in `fortis-receipt GATEWAY_IPV4 eth0 32`.
It checks forwarding, default drop and masquerading before publishing.
Never issue a receipt from CPU, process presence or registration alone.

### Retiring a device

Set recycleRevoked to true only on an issuer with fingerprint-bound
gateway revocation. Run `/opt/fortis/issuer /srv/issuer --recycle` as the
issuer user. The timer runs every minute. Bootstrap also checks for
eligible slots. A pending revoke, incomplete rotation or missing matching
revoked event keeps a slot unavailable. Retry pending revocations separately.
The issuer commits retirement of the device key digest, old certificate
fingerprint and event history in the same transaction as slot release.
The retirement sequence invalidates earlier unclaimed tickets for the slot.
Keep the retired table, event history and gateway deny files during recovery.

For rollback stop the timers and withdraw registration first. Disable new
enrollment before reducing capacity. Check for active assignments above
the old limit. Retain all grants and denials, restore the previous service
configuration and verify the live lease revision before advertising.
Do not roll back a database over newer revocations.

## Optional quality measurements

Use `monitor INTERFACE EXPECTED_PUBLIC_IPV4 --quality` after upgrading
the receipt parser, health relay, registration agent and directory. The
monitor first verifies normal DNS and HTTPS egress. It then sends three
additional tunnel-bound DNS queries with a 500 ms deadline each. The
extended evidence appends the delay and loss count. Remove the flag to
return to the original evidence format. Keep a separate monitor identity
and pinned management route for each gateway.

### Ticket-required monitoring

Use the same dedicated slot 32 certificate on the gateway, the publisher
and the canary. Configure one unique fingerprint per gateway. Never reuse
a customer certificate. Retain the issuer's signed snapshot and pin checks.
The ticket cannot create a reservation.

1. Build the monitor image and a fresh `fortis-link` from compatible sources.
   In the FortisWire vpn directory use a clean output directory and
   `make OUT=build-monitor AEGIS_DIR=/path/to/pinned/libaegis fortis-link`.
   Mount that executable separately at `/bin/fortis-link`.
2. Provision the account publisher and gateway as documented in the
   [integration guide](https://github.com/FortisNet/fortisauth/blob/main/docs/integration.md).
   Allow the monitor host to reach only the internal ticket route it needs.
3. For a `token-exit` pool append `--admission` after the gateway IPv4 in
   the container command. Keep the private bridge and restricted mounts.
   The canary asks the monitor helper to sign a fresh request with client.key.
   The account API selects the acknowledged ticket by gateway and certificate.
   The helper returns the ticket over a local socket. The canary passes it to
   `ticket-client` before the normal slot and route exchange.
4. Confirm the reported slot is 32 and the expected exit and DNS probes
   pass after two consecutive renewals. Test a withdrawal and verify the
   tunnel closes. Check that a customer reservation taking slot 32 suppresses
   the monitor grant. Never expose the ticket or private key in logs.
5. To revert, drain the pool, restore paid mode on the publisher and gateways,
   restart the canary without the flag and check a fresh signed revision.
   Do not erase lease revisions or denial records.

For an offline integration check, compile `test_monitor_proof.cpp` with the
same C++23 headers and libraries as monitor.cpp. In account-page run
`npm test` with absolute paths in `MONITOR_TEST_PROOF` (that test binary),
`MONITOR_TEST_CREDENTIALS` (FortisWire vpn/tests/credentials.sh),
`MONITOR_TEST_GATEWAY` (vpn/build/admission) and `FORTIS_TEST_LINK`
(vpn/build/fortis-link). Use disposable credentials only.

### Dynamic capacity

Install the [Stage 2.9 supervisor and controller](../../../docs/fortiswire-managed-gateway.md#stage-29--change-capacity-without-restarting)
before upgrading the gateway receipt command. The receipt reads the local
`fortiswired --capacity available` output and caps issuer availability at
that value. A full or drained gateway can remain healthy with zero slots
available. If the supervisor cannot report capacity, the old evidence
expires. No extra SSH permission or public endpoint is needed.

### Access for the capacity controller

A controller on another host can change the limit in small steps through
[channel-guard.cpp](channel-guard.cpp). Give it its own SSH key and no shell,
port forwarding or other doas rule. Restrict the key to its source address and
force `/usr/bin/doas -n /usr/libexec/fortis/channel-guard`. The doas rule allows
only the guard, without arguments, and passes on `SSH_ORIGINAL_COMMAND`.

Build it with `g++ -std=c++23 -O2 -static -s channel-guard.cpp -o channel-guard`,
run `./channel-guard --self-test` and install it owned by root with mode 0700.
The guard answers one fixed status request and accepts one step between 32, 48
and 64. The gateway refuses a step based on an old revision or during a drain.
Keep the status request equal to the one the controller sends.

Stop the controller before you restart a gateway and start it afterwards.
Otherwise it sees a changed configuration and stops making changes. Check that
its journal shows decisions again, not only a running service.
