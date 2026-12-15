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
