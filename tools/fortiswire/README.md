# Local FortisWire internet test

Use a trusted Node OS package archive without wireguard-tools, the sibling Node and Flutter checkouts, Docker Desktop with Linux TUN, and the existing local build images `fortis-kernel-toolchain-qualification:20261202` and `fortis-node-native-build:local-aarch64`. The Node checkout needs its pinned OpenSSL 3.5.10 source archive. From the Node OS checkout on Apple Silicon run

```sh
sh tools/fortiswire/build-test-root.sh /path/to/aarch64.container-root.tar fortis-node-os:fortiswire-exit-aarch64
FW_FLUTTER_TEST=1 ../app-vpn/tool/fortiswire-internet.command
```

The image includes the package root, base layout and BusyBox links. It uses Docker's kernel. This test covers userspace, the repository firewall with temporary rules, and transient static workers. It does not boot the cloud image or install a service. The test loads the firewall only inside a new gateway container. Never load this ruleset into the host namespace. There are no published ports. The client has only an internal network, while the gateway has a second network for internet traffic.

For Linux-only checks, run `sh tools/fortiswire/internet-test.sh STATIC_PACKAGE LOCAL_IMAGE` using the matching architecture and the output from `sh vpn/point/build-static.sh aarch64 NEW_DIRECTORY` in Node. The script checks DNS and web forwarding counters, disconnect, reconnection and peer loss. The interactive launcher skips forced peer loss. Disposable sessions expire after four minutes and containers after 30 minutes.
