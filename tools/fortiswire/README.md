# Local FortisWire internet test

Use a trusted Node OS package archive without wireguard-tools, the sibling Node and Flutter checkouts, Docker Desktop with Linux TUN, and the existing local build images `fortis-kernel-toolchain-qualification:20261202` and `fortis-node-native-build:local-aarch64`. The Node checkout needs its pinned OpenSSL 3.5.10 source archive. From the Node OS checkout on Apple Silicon run

```sh
sh tools/fortiswire/build-test-root.sh /path/to/aarch64.container-root.tar fortis-node-os:fortiswire-exit-aarch64
FW_FLUTTER_TEST=1 ../app-vpn/tool/fortiswire-internet.command
```

The image includes the package root, base layout and BusyBox links. It uses Docker's kernel. This test covers userspace, the repository firewall with temporary rules, and transient static workers. It does not boot the cloud image or install a service. The test loads the firewall only inside a new gateway container. Never load this ruleset into the host namespace. There are no published ports. The client has only an internal network, while the gateway has a second network for internet traffic.

For Linux-only checks, run `sh tools/fortiswire/internet-test.sh STATIC_PACKAGE LOCAL_IMAGE` using the matching architecture and the output from `sh vpn/point/build-static.sh aarch64 NEW_DIRECTORY` in Node. The script checks DNS and web forwarding counters, disconnect, reconnection and peer loss. The interactive launcher skips forced peer loss. Disposable sessions expire after four minutes and containers after 30 minutes.

## Temporary cloud test

Use only on an approved, dedicated x86-64 Node OS test droplet with the standard drop-policy firewall, no active forwarding, an idle UDP port 41202, TUN, nftables NAT, and passwordless doas for the alpine operator. Verify the host key independently before recording it. The operator needs a stable public IPv4 address shared by SSH and the Docker client. Use trusted builds from the same Node revision for both architectures. The local client uses the Docker image described above to set routes in its own namespace.

From the Node checkout, build both packages into new directories with the cached native build images, then switch to Node OS.

```sh
sh vpn/point/build-static.sh aarch64 "$PWD/build/exit-client"
sh vpn/point/build-static.sh x86_64 "$PWD/build/exit-server"
cd ../node-os
sh tools/fortiswire/staging-test.sh "$DROPLET_IP" "$PINNED_HOSTS" "$SSH_IDENTITY" \
  ../node/build/exit-client ../node/build/exit-server
```

The script verifies package manifests, transfers only the server binary, gateway script and disposable server credentials with the public client pin over strict SSH, and checks the uploaded hashes. The CA private key and client private key stay local. The Linux client allows only the droplet's UDP endpoint on its outer interface. All inner DNS and HTTPS traffic goes through FortisWire. The gateway permits UDP DNS to 1.1.1.1 and public IPv4 TCP 443. The test uses an example.com HTTPS request. It leaves the existing host services and persistent firewall configuration alone.

The automated run exercises the Flutter dashboard and checks positive gateway counters for DNS, HTTPS, established returns and masquerade. It then stops the temporary gateway during an active connection and checks removal of the Linux client route. Set `FW_FLUTTER_TEST=run` to use the interactive Flutter Debug app instead of automated tests. Connect promptly and quit the app when finished. The gateway loop expires after roughly three minutes, even with an open app.

The remote helper enables forwarding on eth0 and the transient TUN only. It restores eth0 forwarding to zero and deletes only its tagged rules and NAT table on exit. The local launcher checks for residual state and removes the temporary directory. After a hard interruption, verify the UDP socket, forwarding settings, tagged rules and /run/fwtest directory on the test host before retrying. Never flush the host ruleset. This is a disposable staging check, with no service installation or automatic renewal.

### Android client

Use the sibling Flutter launch script `tool/fortiswire-android.sh` with the droplet IP, verified known-hosts file, identity path and x86-64 server package. It sets the Android emulator serial and selects `android` as the client argument. The staging helper restricts provisioning to the disposable FortisLab emulator, installs test files into the Debug app's private directory and waits for terminal input. No Docker client or desktop relay participates in this path. Check the printed gateway counters for forwarded DNS, TCP 443, replies and masquerade after testing. Full-emulator mode also installs the independent probe APK. Type `check` after connecting to compare its public IPv4 address with the droplet's through a fixed TLS request to 1.1.1.1. The APK checks for a VPN transport before sending the request. A mismatch fails the test. The probe reports its last stage, elapsed milliseconds from app creation through connection setup and total elapsed milliseconds. A value of -1 for connect_ms means connection setup had not completed. These figures include Android scheduling and TLS work. They are not tunnel round-trip measurements. The app receives no credentials.

Type `steady` to run five independent checks at least six seconds apart. The helper compares authenticated session counts in the gateway log to catch silent reconnects, even if Android retained the same interface. This tests continuity over the sample window and cannot establish long-term reliability.

Type `outage` to check the exit, pause only the temporary FortisWire gateway, wait for the probe to time out and restart the worker with the same pins. The helper checks the exit address again and verifies that Android kept the same TUN interface index. It exits on a failed assertion and cleans up. The original staging timeout continues during the pause. An isolated timeout does not establish absence of leaks on every network or after process death.

The Android launcher defaults to full-emulator mode. `FW_ANDROID_SCOPE=app` selects the original single-app mode. When using the staging script directly the default is app-only. The full test relies on Android's ranchu emulator hardware profile. Only the test Android user changes routing. Full-emulator traffic includes background services and counts against cloud bandwidth.
