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
   registry.sqlite3 read-only. Revoked slots stay reserved.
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

For the separate London qualification lease receiver, run `./monitor --leases`
only on the designated host with the existing /opt/fw-london chroot. The
receiver acknowledges a snapshot only after the gateway accepts it.

For rollback disable advertising before reverting either binary. Preserve
issuer reservations and revocations.
