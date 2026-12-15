# Test node discovery

The standalone client registers a Node OS machine with the restricted test directory. It runs unprivileged, makes only outbound HTTPS requests and does not start a VPN. Its identity is independent of the node operator, gateway and certificate issuer.

Build in this folder with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o /tmp/discovery .` for the x86_64 test host. Run `go test ./...` before deploying. Transfer the executable over verified SSH and compare hashes. Use a new 0700 directory owned by the unprivileged operator, set umask 077 and run `./discovery init` once on the host. Only copy the Base64 public key printed by `./discovery public` into the directory allowlist. Keep node.key private.

The London test instance runs under alpine in ~/fw-discovery. After a reboot, verify no process for this instance remains, then run from that folder:

```sh
umask 077
nohup ./discovery lon-test-01 </dev/null >agent.log 2>&1 &
echo $! >agent.pid
```

Check for HTTP 204 and confirm lastSeen advances in the directory. The process reports status transitions. Stop only the matching process after verifying its PID and executable. The listing expires after 90 seconds. Remove the server-side approval to retire the key. This test process is separate from PID 1 and needs a restart after a reboot. No changes to boot, forwarding or firewall rules are required.

## Optional gateway readiness

Deploy the matching vpn-page directory handler before enabling v3. Set
`RequireHealth` and `VPNReady` on the approved node in the directory
configuration. The former rejects earlier heartbeats even after a restart.
The latter is the operator's permission to advertise service. Leave
`VPNReady` false until the checks below are working.

1. Build `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o canary ./cmd/canary`
   for an x86 Linux monitoring client. Enroll it independently and reserve
   its slot in the issuer. Run `./canary fwpoint0 EXPECTED_PUBLIC_IPV4` every
   10 seconds with permission to bind sockets to that TUN. Both the resolver
   at 1.1.1.1 and HTTPS to vpn.fortisnet.io use that interface. The client
   requires a fresh matching directory response within seven seconds.
   An empty result or nonzero exit is a failed measurement.
2. On the issuer, install gateway_health.py beside enrollment.py. Run
   `python3 /path/to/gateway_health.py EXPECTED_EXIT CANARY_ADMIN_IP GATEWAY_ADMIN_IP`
   from the issuer state directory every ten seconds with overlapping runs
   disabled. It reads accounts.json and opens registry.sqlite3 read-only.
   Only distinct automatic slots without a devices row count as free,
   following bootstrap. Keep the monitoring reservation outside that pool.
   The expected exit must be the issuer primary or a verified backup.
3. Provision independent SSH keys canary.identity and receipt.identity
   in the issuer state directory with mode 0600. Pin the two management
   hosts in health.hosts after independent verification. Restrict each
   monitor account key with `restrict,command="..."` to exactly one command.
   On the client force the canary invocation from step 1. On the gateway
   force `doas -n /bin/sh /usr/local/libexec/receipt.sh EXPECTED_EXIT eth0`
   with permission only for that exact root-owned script and fixed arguments.
   Substitute the actual interface and exit address. The issuer sends the
   original timestamp, address and free count over stdin. The receiver checks
   the service, forwarding on both interfaces, default drop policy and NAT
   and atomically publishes /run/fortiswire-health.json. Failures leave
   previous results to expire. This samples one slot. It cannot certify
   every slot or every rule. No public monitoring endpoint is required.
4. Set `FORTIS_GATEWAY_HEALTH=/run/fortiswire-health.json` for discovery.
   The directory signs no grants. The node signs ID, heartbeat time, CPU
   (−1 if missing), original check time, readiness and free count. Missing
   or unsafe files produce an unavailable heartbeat. A read-only root-owned
   file in a trusted directory is required. Synchronize clocks. A result
   expires 20 seconds after measurement, even if registration continues.
   Zero free slots still allows devices with existing signed reservations.
   Legacy nodes retain v1/v2 behavior when the variable is unset.

For rollback disable advertising before reverting either binary. Never
clear the issuer's reservations or revocations as part of a rollback.
