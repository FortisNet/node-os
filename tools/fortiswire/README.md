# Local FortisWire internet test

For operator enrollment, certificate revocation, the exit firewall and PID 1 tests, see the [managed gateway guide](../../docs/fortiswire-managed-gateway.md).

Use a trusted Node OS package archive without wireguard-tools, the sibling FortisWire and Flutter checkouts, Docker Desktop with Linux TUN, and the existing local build images `fortis-kernel-toolchain-qualification:20261202` and `fortis-node-native-build:local-aarch64`. The FortisWire checkout needs its pinned OpenSSL 3.5.10 source archive. From the Node OS checkout on Apple Silicon run

```sh
sh tools/fortiswire/build-test-root.sh /path/to/aarch64.container-root.tar fortis-node-os:fortiswire-exit-aarch64
FW_FLUTTER_TEST=1 ../vpn/tool/fortiswire-internet.command
```

The image includes the package root, base layout and BusyBox links. It uses Docker's kernel. This test covers userspace, the repository firewall with temporary rules, and transient static workers. It does not boot the cloud image or install a service. The test loads the firewall only inside a new gateway container. Never load this ruleset into the host namespace. There are no published ports. The client has only an internal network, while the gateway has a second network for internet traffic.

For Linux-only checks, run `sh tools/fortiswire/internet-test.sh STATIC_PACKAGE LOCAL_IMAGE` using the matching architecture and the output from `sh vpn/point/build-static.sh aarch64 NEW_DIRECTORY` in Node. The script checks DNS and web forwarding counters, disconnect, reconnection and peer loss. The interactive launcher skips forced peer loss. Disposable sessions expire after four minutes and containers after 30 minutes.

## Persistent SSH trust for staging

Keep each verified host public key in a dedicated file under `~/.ssh` with mode 0600. A Git worktree or release output directory can disappear during cleanup. On the London test Mac use `ssh fortiswire-london`. Its alias and both local launchers use the same file. For scripts that take explicit arguments, set

```sh
export PINNED_HOSTS="$HOME/.ssh/fortiswire-london.known_hosts"
export SSH_IDENTITY="$HOME/.ssh/digitalocean_id_ed25519"
ssh-keygen -lf "$PINNED_HOSTS"
```

After a rebuild verify the droplet name and IP in DigitalOcean. Compare the ED25519 fingerprint with the **Fortis SSH host key** line in the recovery console boot messages, or run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` from a trusted console shell. Replace the dedicated file only after an exact match. Keep strict checking enabled and preserve unrelated known hosts.

## Temporary cloud test

Use only on an approved, dedicated x86-64 Node OS test droplet with the standard drop-policy firewall, no active forwarding, an idle UDP port 41202, TUN, nftables NAT, and passwordless doas for the alpine operator. Verify the host key independently before recording it. The operator needs a stable public IPv4 address shared by SSH and the Docker client. Use trusted builds from the same Node revision for both architectures. The local client uses the Docker image described above to set routes in its own namespace.

From the FortisWire checkout, build both packages into new directories with the cached native build images, then switch to Node OS.

```sh
sh vpn/point/build-static.sh aarch64 "$PWD/build/exit-client"
sh vpn/point/build-static.sh x86_64 "$PWD/build/exit-server"
cd ../node-os
sh tools/fortiswire/staging-test.sh "$DROPLET_IP" "$PINNED_HOSTS" "$SSH_IDENTITY" \
  ../fortiswire/build/exit-client ../fortiswire/build/exit-server
```

The script verifies package manifests, transfers only the server binary, gateway script and disposable server credentials with the public client pin over strict SSH, and checks the uploaded hashes. The CA private key and client private key stay local. The Linux client allows only the droplet's UDP endpoint on its outer interface. All inner DNS and HTTPS traffic goes through FortisWire. The gateway permits UDP DNS to 1.1.1.1 and public IPv4 TCP 443. The test uses an example.com HTTPS request. It leaves the existing host services and persistent firewall configuration alone.

The automated run exercises the Flutter dashboard and checks positive gateway counters for DNS, HTTPS, established returns and masquerade. It then stops the temporary gateway during an active connection and checks removal of the Linux client route. Set `FW_FLUTTER_TEST=run` to use the interactive Flutter Debug app instead of automated tests. Connect promptly and quit the app when finished. The gateway loop expires after roughly three minutes, even with an open app.

The remote helper enables forwarding on eth0 and the transient TUN only. It restores eth0 forwarding to zero and deletes only its tagged rules and NAT table on exit. The local launcher checks for residual state and removes the temporary directory. After a hard interruption, verify the UDP socket, forwarding settings, tagged rules and /run/fwtest directory on the test host before retrying. Never flush the host ruleset. This is a disposable staging check, with no service installation or automatic renewal.

### Android client

Use the sibling Flutter launch script `tool/fortiswire-android.sh` with the droplet IP, verified known-hosts file, identity path and x86-64 server package. It sets the Android emulator serial and selects `android` as the client argument. The staging helper restricts provisioning to the disposable FortisLab emulator, installs test files into the Debug app's private directory and waits for terminal input. No Docker client or desktop relay participates in this path. Check the printed gateway counters for forwarded DNS, TCP 443, replies and masquerade after testing. Full-emulator mode also installs the independent probe APK. Type `check` after connecting to compare its public IPv4 address with the droplet's through a fixed TLS request to 1.1.1.1. The APK checks for a VPN transport before sending the request. A mismatch fails the test. The probe reports its last stage, elapsed milliseconds from app creation through connection setup and total elapsed milliseconds. A value of -1 for connect_ms means connection setup had not completed. These figures include Android scheduling and TLS work. They are not tunnel round-trip measurements. The app receives no credentials.

Type `steady` to run five independent checks at least six seconds apart. The helper compares authenticated session counts in the gateway log to catch silent reconnects, even if Android retained the same interface. This tests continuity over the sample window and cannot establish long-term reliability.

Type `outage` to check the exit, pause only the temporary FortisWire gateway, wait for the probe to time out and restart the worker with the same pins. The helper checks the exit address again and verifies that Android kept the same TUN interface index. It exits on a failed assertion and cleans up. The original staging timeout continues during the pause. An isolated timeout does not establish absence of leaks on every network or after process death.

The Android launcher defaults to full-emulator mode. `FW_ANDROID_SCOPE=app` selects the original single-app mode. When using the staging script directly the default is app-only. The full test relies on Android's ranchu emulator hardware profile. Only the test Android user changes routing. Full-emulator traffic includes background services and counts against cloud bandwidth.

### Android without a cloud deployment

On Apple Silicon, use the same local ARM64 Node OS image and Android SDK as above. Run from Node OS with the sibling checkouts available.

```sh
sh ../vpn/tool/fortiswire-android.sh --local
```

This creates a fresh FortisLab emulator. The emulator generates its own signing key and receives a disposable certificate. Press **Connect** and accept the Android test VPN request. The Android app reports the negotiated cipher and its HTTPS result. A UDP relay bound to Mac loopback port 41202 carries encrypted datagrams between the emulator and an isolated Docker client namespace. The gateway still checks the pinned certificate and source. By default only DNS to 1.1.1.1 and public TCP 443 can be forwarded from the emulator. A desktop and local gateway can share a public IP. Inspect gateway counters when verifying the route.

In the launch terminal, enter **status** for the session log, firewall counters and queue information. Enter **revoke** to suspend slot 1, then **restore** within a few seconds to exercise automatic recovery. Check that the Android TUN index holds while the gateway creates a new authenticated session. After retry exhaustion, disconnect and reconnect manually. Press Enter on an empty line to terminate and remove the lab.

**sample** takes two readings ten seconds apart inside the disposable gateway. The [sampler](gateway-sample.sh) reads cgroup v2 CPU microseconds and current memory bytes for the whole container, including helpers. Divide the CPU delta by elapsed microseconds for the average fraction of one core. Memory readings are snapshots. TUN counters cover inner packets. Discard rows on error or a changed interface index. The [link snapshot](link-snapshot.sh) reports MTU, queue counts and drops without modifying the NIC, kernel or host routing. These virtual devices use Docker's kernel. Measure each provider before changing queue or IRQ settings.

To test the fallback cipher, run `FW_LAB_ARCH=aarch64 sh vpn/point/build-cipher-lab.sh NEW_DIRECTORY` in Node and set `FW_LAB_GATEWAY` to the absolute path of the generated `chacha` subdirectory when starting the local emulator. Use only a trusted local build. The checksum detects file changes and does not authenticate the builder.

### Shared gateway and routed IPv6

The local Android emulator uses a shared gateway and provisions the handover marker with both the normal build and the cipher fixtures. The loopback relay preserves two independent UDP sources during replacement. Rebuild both cipher fixtures with the matching FortisWire checkout before testing the shared gateway. Keep the staging launcher and the production firewall independent of these local options.

For a three-namespace forwarding test, use the same trusted static ARM64 package and Node OS image as the local gateway check.

```sh
FW_ROUTED_V6=1 sh tools/fortiswire/gateway-test.sh "$PACKAGE" fortis-node-os:fortiswire-exit-aarch64
```

The client, shared gateway and backend run on two internal bridges without a public uplink. The backend owns a simulated public IPv6 destination on loopback. Only the gateway routes between bridges. A separate nft process applies the Node OS policy and two temporary service grants in that namespace. Require full-size UDP, a 128 KiB TCP echo, counters in both directions and client route cleanup. The server routes a private /64 per slot. A real deployment needs a provider prefix or another explicit uplink policy and independent leak checks.

For the Linux internet test, `FW_SHARED_GATEWAY=yes` selects shared admission, `FW_DUAL_STACK=yes` selects the version 2 exit on both peers and `FW_PUBLIC_TRANSPORT=yes` permits general public IPv4 TCP and UDP behind the existing address restrictions. Classic DNS stays limited to 1.1.1.1 on port 53. These flags do not add a public IPv6 uplink. The local Android launcher accepts public transport alone or both flags together for its isolated dual-stack fixture. Neither test changes the cloud image.

### Device issuance and direct Linux client checks

Run `sh tools/fortiswire/test-issue-device.sh` with OpenSSL 3 and Python 3. The local Android and iOS issuer takes a fresh 32-byte challenge from the host, a P-256 public key and a signature from the device. The issuer accepts a challenge for ten minutes based on the original file modification time on the trusted operator host. It requires a filesystem with hard links and rejects future timestamps. It atomically claims the challenge before signature verification and issues a one-day client certificate with a fixed identity. Only this certificate is pinned for the device. Keep each issuer directory private and single-use. The test covers issuance, concurrent claims, expiry, replay, changed challenges, wrong signatures and malformed input. This is local authorization through the disposable harness. A public registration endpoint would need separate account authentication, device registration, limits and revocation.

Run `FW_DESKTOP_TEST=yes FW_SHARED_GATEWAY=yes FW_PUBLIC_TRANSPORT=yes sh tools/fortiswire/internet-test.sh "$PACKAGE" "$NODE_OS_IMAGE"` with the static package and ARM64 image. The client container gets CHOWN to set socket ownership plus SETUID and SETGID to run the caller unprivileged. The gateway gets none of those extra capabilities. This exercises the Linux control path with a Python caller. The Flutter window needs a separate Linux environment.

### Android IPv6 and uninterrupted TCP

In the sibling Flutter checkout run `FW_DUAL_STACK=yes FW_PUBLIC_TRANSPORT=yes sh tool/fortiswire-android.sh --local`. This option adds a second private bridge and one disposable echo backend, separate from public IPv4 egress. The simulated IPv6 destination has a specific /128 route on the gateway. The firewall accepts only UDP 15353 and TCP 18443 to that destination from the slot-one lease, and established replies. Do not enable this fixture on a live gateway.

With the VPN connected, enter `stream6`. The [check](check-mobile-v6.sh) takes about four minutes and requires a fresh authenticated association while one TCP socket stays open. The launcher stops on a failed assertion. The `status` command shows gateway sessions, packet counters, backend connections and interface indices. Disconnect and press Enter to remove the namespaces. The Linux-only `FW_ROUTED_V6=1` fixture shares the same routing and firewall helpers. The public IPv6 internet remains outside both tests.

## Android device identity

Both Android harnesses source [android-enroll.sh](android-enroll.sh). Use a fresh FortisLab emulator. The debug app generates a P-256 key in Android Keystore and sends a signed one-time challenge and public key to the disposable issuer. The gateway pins the resulting client certificate. The launcher writes only public profile data and requests one activation. It waits for the local authentication tag and checks that neither a client private key nor a legacy envelope is present. Recreate the emulator after a failed activation. The desktop fixture still uses temporary key files.

For a forced ChaCha20-Poly1305 test on ARM64, run `FW_LAB_ARCH=aarch64 sh vpn/point/build-cipher-lab.sh "$NEW_DIRECTORY"` in Node with an unused absolute path. In the Flutter checkout run `FW_LAB_GATEWAY="$NEW_DIRECTORY/chacha" FW_DUAL_STACK=yes FW_PUBLIC_TRANSPORT=yes sh tool/fortiswire-android.sh --local`. Connect, confirm the cipher and HTTPS result, then enter `stream6`. The automatic selection fixture is in `$NEW_DIRECTORY/auto`. Keep the instrumented gateways out of release images.

### Verify resolver restrictions

The Linux exit check in `internet-test.sh` now requires the paired FortisWire checkout's `vpn/point/exit_check.py`. Run it with `FW_SHARED_GATEWAY=yes` and each value of `FW_PUBLIC_TRANSPORT` (`no` and `yes`). The client sends a UDP datagram and tries a TCP connection on port 53 to an alternate destination. Both counters at the end of the forward chain must advance. A second chain at priority 10 traps any accidental accept and must count zero packets. The normal DNS and HTTPS checks must still succeed. The additional chain exists only in the disposable Linux test. This checks plain DNS forwarding. Encrypted DNS over permitted HTTPS and platform resolver fallback require separate checks.

### Check Android traffic during temporary suspension

On a connected local emulator with `FW_PUBLIC_TRANSPORT=yes`, enter `recovery` after any continuous stream has finished. The [recovery check](check-mobile-recovery.sh) uses the separate probe app. It requires the VPN transport, expected default routes and configured DNS, then tests an IPv4 TCP connection to port 80 without sending HTTP data. The check suspends the disposable slot, waits for gateway interface removal, requires a failed TCP connection and restores the slot. It requires a fresh gateway admission, another successful TCP connection and the same Android interface index throughout. A timeout without the routing and admission checks would be inconclusive. This test does not cover physical-network changes or the app process being killed.

### Managed qualification paths

Run the [isolated HTTPS and SSH stack](../../docs/fortiswire-mobile-enrollment.md#isolated-service-qualification) and [offline PID 1 reboot test](../../docs/fortiswire-managed-gateway.md#optional-vm-packaging-and-reboot-test) separately.

For an authorized, dedicated staging droplet only, set `FW_MANAGED_TEST=1` on the five-argument staging-test.sh command with Linux client and server packages. The harness creates a temporary chroot, registry, TUN and source-restricted forwarding rules. A local test issuer advances its clock, replaces the pinned client and tests public DNS and HTTPS through the gateway. Revocation must remove the route while UDP 41202 remains bound. Verify the final cleanup message. This test uses privileged staging SSH, leaves the installed OS in place and does not deploy a public enrollment origin.

### Android offline recovery

Start the sibling VPN launcher with `FW_PUBLIC_TRANSPORT=yes sh tool/fortiswire-android.sh --local` from the VPN checkout. Once the emulator verifies HTTPS, enter **outage** for 50 seconds in airplane mode or **recovery** for a gateway suspension. Both require a successful independent TCP probe before and after, a failed probe during the interruption, the original VPN interface index and fresh gateway admission. Only use the disposable FortisLab emulator. The local relay keeps the source address stable.

### Authenticated roaming qualification

Use matching Node and Node OS sources and freshly rebuilt static packages. The opt-in service configuration is in the [managed gateway guide](../../docs/fortiswire-managed-gateway.md#authenticated-roaming).

* In Node, run `FW_ROAM_TEST=dynamic FW_MANAGED_TEST=1 FW_POOL_TEST=1 FW_SHARED_GATEWAY=yes sh vpn/point/linux-test.sh` for mixed fixed and roaming slots, a wrong pin and revocation after a source change.
* In Node OS, run `FW_ROAM_TEST=dynamic FW_MANAGED_TEST=1 FW_FLUTTER_TEST=1 sh tools/fortiswire/internet-test.sh "$ARM64_PACKAGE" fortis-node-os:fortiswire-exit-aarch64` for the managed exit, DNS policy and the Linux Flutter control tests.
* Set `FW_ROAM_TEST=dynamic` on the managed-boot.sh command with a matching x86_64 package to load the roaming firewall rules and check persistent revocation over two offline boots.
* From the VPN checkout, run `FW_ROAM_TEST=dynamic FW_MANAGED_TEST=1 FW_PUBLIC_TRANSPORT=yes sh tool/fortiswire-android.sh --local` and accept the emulator VPN prompt. Connect within three minutes. The automated check takes the emulator offline, changes relay address, checks the gateway UDP peer and revokes the device.

The Docker internet and emulator tests permit only specified addresses on a private bridge. The tests load the roaming gateway configuration without opening a UDP listener to the public internet. They use disposable credentials. The public firewall is tested separately. A physical carrier handover, public TLS enrollment and external load tests are separate release gates.

### Discovery CPU samples

The discovery agent reads the aggregate CPU row in /proc/stat every ten seconds. The used fraction counts steal as lost capacity and excludes idle and iowait. The first eight fields already include guest time. The v2 signature covers the integer percentage, node ID and timestamp. A first sample, reset or unreadable counter produces a v1 heartbeat with no measurement. No user addresses, packet contents or per-client counters are collected. Upgrade the directory to support both versions before updating the agent.

## Restricted Mac test gateway

The London test node uses [mac-test-gateway.sh](mac-test-gateway.sh) with a verified static fortiswired package and a dedicated /opt/fw-london chroot. This setup is separate from the base image and PID 1. The chroot holds /fortiswired, /dev/net/tun and /var/lib/fortis/fortiswire (0711). The gateway key stays on that node. Transfer only its P-256 CSR to the test issuer and install the returned server.test certificate and CA. Keep server.key root-owned and 0600.

The dedicated fortis account accepts only the test issuer's pinned public key from the approved website host. Its root-owned authorized_keys uses restrict and a forced doas command. The sole doas grant for that user is /usr/sbin/chroot /opt/fw-london /fortiswired --manage with exact arguments. The issuer verifies the node's SSH host key through the fixed relay. Never use an operator key for this endpoint.

The root supervisor takes the gateway IPv4 and a single approved testing IPv4 as arguments. It admits UDP 41202–41209 from the approved address. Authenticated fwpoint sessions can reach public IPv4 destinations through eth0 with masquerading. The firewall blocks host input, private networks, link-local metadata and reserved destinations. Only established or related traffic may return. The Mac captures and drops IPv6 for this IPv4 test. Its temporary nft rules carry the fw-london-test tag. It requires idle interfaces and forwarding disabled at startup. After verifying the PID in /run/fw-london.pid, send TERM to the supervisor to stop the gateway and restore forwarding. Verify no tagged rules, NAT table or fwpoint interfaces remain. Check the discovery agent independently. Both test processes need restarting after a reboot.

## Optional same-location recovery

One issuer can provision a pool of up to four gateways. Leave the private issuer directory unchanged for single-gateway operation. For a new pool reserve the same client slots, tunnel addresses and port layout on every gateway. Each gateway needs its own private key and server certificate under the same CA. Register each gateway with identical location text and verify fresh CPU readings and VPN readiness.

Create `failover.json` beside `accounts.json`. The following example uses placeholders for public IPv4 addresses.

```json
{"primary":"PRIMARY_IP","location":"London, UK","backups":["BACKUP_IP"]}
```

* Match the primary to the configured gateway. Keep its `server.pem` and `admin.ip` in place.
* For each backup, put its public server certificate in `backups/BACKUP_IP.pem` and the SSH management IPv4 address in `backups/BACKUP_IP.ip`. Verify its host key independently and pin it in `gateway.hosts`. Authorize the issuer's existing management identity for the restricted gateway command. Keep server private keys on their respective gateways.
* The issuer checks the CA, serverAuth usage, server.test identity and distinct keys. New profiles carry signed IP-to-certificate mappings. All members must acknowledge grants before a profile is returned. An outage may delay enrollment or renewal. Existing single-server devices retain their original membership on renewal. Revoke and re-enroll to change membership.
* Revocation targets the original pool even if the configuration changes. Keep the original management destinations, host pins and credentials until outstanding revocations are acknowledged. A pending revoke can leave a disconnected gateway authorized until it receives the operation or the certificate expires. Monitor retries. Never repoint the primary management address while profiles remain outstanding.

Run `python3 -B -m unittest test_enrollment` from this directory. Before enabling a real pool, verify an authenticated failover in staging, the new exit IP, DNS, failed-directory behavior, recovery after a network change, manual disconnect during recovery and revocation on every gateway.

## AEGIS-128L qualification

Run `sh tools/fortiswire/check-aegis.sh arm64` and `sh tools/fortiswire/check-aegis.sh amd64` from Node OS with the matching sibling FortisWire checkout. The build fetches a pinned libaegis source and Alpine build dependencies. The test container runs with networking disabled except loopback, no capabilities and no TUN. Confirm that the output explicitly reports AEGIS. A fallback-only result does not qualify the accelerated path. Emulation only checks functionality.

This exercises the experimental Linux userspace transport with disposable credentials. It does not boot Node OS or change the stock image, kernel configuration, signed packages or gateway. No kernel crypto driver is required. See the [experimental wire specification](https://github.com/FortisNet/fortiswire/blob/main/docs/protocol/specification.md#isolated-aegis-128l-experiment).

### Temporary London direct UDP test

Use the [Android test launcher](../../../vpn/DEVELOPMENT.md#direct-london-udp-exit-test) with a newly built strict AEGIS gateway. This test targets the existing London NAT setup only. It needs eth0 forwarding already enabled, the existing fwpoint forwarding restrictions and masquerade rule, free UDP 41212 and an unused fwpoint10 interface. It adds a uniquely tagged input rule for the SSH client's verified source IP and starts one time-limited process from a private tmpfs directory. Only fwpoint10 gets a temporary forwarding setting. Teardown checks for removal of the listener, interface, tagged firewall rule and credentials. Existing listeners and host forwarding settings must stay untouched.

The optional [one-hour Android test](../../../vpn/DEVELOPMENT.md#one-hour-android-stability-and-leak-test) uses a 4,200-second process alarm instead of the usual 150 seconds. Its temporary input drop precedes established-flow acceptance and matches only the verified test source, London destination, eth0 and UDP 41212. The supervisor removes it after 15 seconds. Both test rules carry the unique directory tag so the exit trap can remove either. Check the drop counter and the final cleanup result. A missing SSH session or a process alarm alone does not prove cleanup.
