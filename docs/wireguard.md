# Operating WireGuard on Node OS

An operator can give an enrolled Fortis device an expiring WireGuard peer lease or delegate that decision to the node application. By default, an enabled tunnel carries HTTPS to this node’s private address. Dedicated native hosts can opt into an IPv4 internet exit. WireGuard starts disabled.

## Which component owns each part

| Component | Responsibility |
| --- | --- |
| Client | Generate the WireGuard key pair, store the private key locally, and apply the configuration that comes back from enrollment. |
| Node application | Authenticate the device, apply the application's enrollment policy and quota, decide when the client should add, remove or replace a peer, and display the result. The application gets the device ID from the bearer token. |
| Node OS | Enable the service, carry out allowed peer changes, save leases and the server key, assign an address, enforce limits, and publish the public dashboard. The administrator can approve, revoke or block a peer independently of the application. |
| Linux kernel | Authenticate and encrypt WireGuard traffic, route each peer's assigned address, and enforce the firewall rules. |

For application-managed peers, enable host delegation with `fortis wireguard set NODE_MANAGED 1`. With delegation off, the application can claim an operator-approved lease. With delegation on, the authenticated application flow can provision the peer and request its removal. The current node endpoint applies the existing device authentication, attestation configuration and quota. Additional eligibility rules belong in the node application. In both modes, Node OS checks its slot cap, block list, lease deadline and tunnel routing policy.

The node worker calls the host helper through a Unix socket at `/run/fortis-wireguard/control.sock`. This is a local file used for communication between processes on the same host. Node OS mounts the socket directory read-only into the worker and Linux supplies the caller's identity to the helper. The worker forwards a verified device ID and its public key. Node OS keeps the server private key, preshared keys, Linux networking capabilities and privileged CLI commands on the host. The helper starts as root to create the interface and the socket. Before it accepts a request it gives up every Linux capability except `CAP_NET_ADMIN`, for itself and for the `ip`, `wg` and `nft` tools it runs, and it runs with a fixed environment of `PATH` and `TZ`. In a container started without `CAP_SETPCAP` the helper cannot limit the tools it runs in the same way and says so in the log.

## How it works

1. The device generates and stores its own WireGuard private key. In operator-managed mode it gives the operator its Fortis device ID and the matching **public** key over a trusted channel.
2. In operator-managed mode, the operator uses `fortis wireguard approve` to reserve a slot for the exact device and key. The approval starts the lease timer. In delegated mode, the helper reserves and activates the slot as part of the authenticated enrollment request.
3. The device sends its public key to the node’s HTTPS enrollment endpoint with its normal device bearer token. The node applies its existing attestation and request quota policy. It takes the device ID from the verified token.
4. An independent Node OS helper receives the device ID and public key on a Unix socket. Linux socket credentials identify the node worker. That worker can claim approved leases. Root on the host can approve, list and revoke them.
5. Node OS gives the client one private IPv4 address, installs a matching WireGuard peer and opens the corresponding temporary firewall entry. The endpoint returns the server public key, the public UDP endpoint, the client address, the single allowed destination and the expiry time. The device can retry the request without extending the lease.
6. The kernel decrypts and authenticates WireGuard packets and checks the peer’s source address. The host accepts private HTTPS on the tunnel address and port. A ready exit can additionally forward traffic to permitted public IPv4 destinations. HTTPS verifies the server certificate and the application checks bearer tokens on protected endpoints.

The Alpine package `wireguard-tools-wg` supplies the small `wg` configuration tool. The helper uses it only for setup, peer changes and counters. Linux handles packet encryption and transmission. A C++ controller could also call the WireGuard project’s embeddable C library, which sends Generic Netlink messages to the kernel. Using it would remove the occasional `wg` tool invocation and leave packet performance unchanged. [Embeddable WireGuard control library](https://github.com/WireGuard/wireguard-tools/tree/master/contrib/embeddable-wg-library) · [Linux kernel WireGuard Netlink API](https://docs.kernel.org/netlink/specs/wireguard.html)

## Enable an IPv4 exit on a dedicated VM

Use a native Node OS VM with the Node OS firewall active. Set
`net.ipv4.ip_forward=1` in the VM's startup sysctl configuration, for example
in `/etc/sysctl.d/90-fortis-wireguard-exit.conf`. Apply it on the VM and
check the running value with `sysctl net.ipv4.ip_forward`. Run
`ip -4 route show default` inside the VM to identify its uplink.
Docker supports the HTTPS-only profile.

Configure the uplink and DNS before enabling the exit:

```sh
doas fortis wireguard set EXIT_UPLINK eth0
doas fortis wireguard set EXIT_DNS '1.1.1.1 8.8.8.8'
doas fortis wireguard set EXIT_IPV4 1
doas fortis wireguard status
```

Replace the example interface and resolvers with the deployment's
settings. Use one or two public IPv4 DNS resolvers routed through that
uplink, and verify DNS from a connected client. For management networks
with public address space, set `EXIT_BLOCKED_CIDRS` to their space-separated
IPv4 CIDRs before enabling exit mode. These settings also work as
first-boot keys with the prefix `FORTIS_NATIVE_WIREGUARD_`.
`EXIT_IPV4` defaults to `0` on new installations and upgrades.

All active leases can use the internet exit once `exitReady` is true.
Use another host for HTTPS-only leases. Keep the peer's assigned tunnel
`/32` on the server. The enrollment response preserves its top-level
private HTTPS route. A ready exit adds `exitProfile.allowedIps` containing
`0.0.0.0/0` and `exitProfile.dns`. The native VPN client applies those
settings, keeps the WireGuard endpoint reachable over the underlying
network, and enforces its IPv6 and disconnect policy.

The native firewall checks the active lease and traffic limits on every
forwarded packet. It blocks private and other non-public IPv4 ranges,
including link-local metadata addresses. Return traffic must belong to a
tracked connection for the current lease. If a firewall rule is removed,
forwarding closes while the helper reconciles the rules. Use
`doas fortis wireguard set EXIT_IPV4 0` to restore HTTPS-only access.
The host's forwarding sysctl stays under the operator's control.

## Enable it

Use a Node OS build and a signed node release that both include the pilot. The Linux kernel must support WireGuard and nftables. On a Linux host, the Node OS helper owns a single interface named `fortis-wg0`. In Docker, the Linux host or Docker VM provides WireGuard. Use Node OS’s normal Docker capabilities, including `NET_ADMIN`, and publish the chosen **UDP** port if clients connect from outside its Docker network. For example, add `-p 51820:51820/udp` to the normal Docker command. Open that same UDP port on any cloud firewall or router in front of the host.

Supply initial settings at [first boot](first-boot.md). In Docker, the first boot copies `-e` settings to the root-owned `/etc/fortis/orchestrator.conf`. Use `fortis wireguard set` on an existing host to save and apply changes to this configuration.

On a running host, you can also use `fortis wireguard set ENDPOINT node.example.org:51820` and `fortis service on wireguard`. Change the state with `fortis wireguard on|off` or press Space on **WireGuard Protocol** in the interactive Services tab. The supervisor applies changes without restarting the node worker. Changes to the tunnel configuration can recreate the interface and require a fresh peer handshake.

| Host setting | Default | Meaning |
| --- | --- | --- |
| `FORTIS_NATIVE_WIREGUARD` | `0` | Set to `1` to enable the pilot on an HTTPS host. |
| `FORTIS_NATIVE_WIREGUARD_ENDPOINT` | Required when enabled | Address a client can reach, such as `node.example.org:51820`. Accepts a hostname or IPv4 address. Use the external UDP port if NAT remaps it. |
| `FORTIS_NATIVE_WIREGUARD_ADDRESS` | `10.247.172.1` | The node's tunnel address: the first address of an unused private IPv4 subnet of the size below. Choose a subnet that also avoids collisions on your clients. |
| `FORTIS_NATIVE_WIREGUARD_SUBNET_BITS` | `24` | Prefix length of the tunnel subnet, from `16` to `24`. A /24 has room for 253 leases, a /22 for 1021, a /20 for 4093. With a wider subnet the address must be the first of that subnet, for example `10.247.160.1` for a /20. |
| `FORTIS_NATIVE_WIREGUARD_PORT` | `51820` | Dedicated UDP listen port in the host namespace. |
| `FORTIS_NATIVE_WIREGUARD_PEERS` | `32` | Maximum combined number of pending approvals and active peers. Maximum `4096`, and no more than the subnet has room for. |
| `FORTIS_NATIVE_WIREGUARD_LEASE_SECONDS` | `3600` | Seconds from operator approval to expiry, up to one day. |
| `FORTIS_NATIVE_WIREGUARD_UDP_PACKETS` | `2000` | Total incoming encrypted UDP packets per second for the listener, shared by all senders. The burst is half a second of this rate and at least 64 packets. Includes handshakes. |
| `FORTIS_NATIVE_WIREGUARD_UDP_SOURCE_PACKETS` | `1000` | Incoming encrypted UDP packets per second from one sending address, with the same burst rule. Clients behind one address share this limit. |
| `FORTIS_NATIVE_WIREGUARD_PEER_KBYTES` | `256` | Per-peer decrypted traffic rate, applied independently to each direction. |
| `FORTIS_NATIVE_WIREGUARD_TOTAL_KBYTES` | `1024` | Aggregate decrypted traffic rate, applied independently to each direction. A lower aggregate rate also bounds a single peer. |
| `FORTIS_NATIVE_WIREGUARD_NODE_MANAGED` | `0` | Set to `1` to delegate lease creation and self-removal to the authenticated node application. |
| `FORTIS_NATIVE_WIREGUARD_ENROLL_COOLDOWN` | `60` | In delegated mode, seconds a device waits after receiving a fresh lease before it can receive the next one. Zero turns the wait off. Repeating an enrollment for a lease the device holds is never delayed. |
| `FORTIS_NATIVE_WIREGUARD_PUBLIC_MIN_PEERS` | `3` | The public report leaves out traffic and handshake figures while fewer peers than this are configured. Set `1` to always publish them. |
| `FORTIS_NATIVE_WIREGUARD_FWMARK` | `0` | Set Linux’s unsigned mark on encrypted output. Zero clears the mark. |

The rates use nftables byte-rate token buckets. Burst traffic can temporarily exceed the configured rate. The kernel drops excess packets so TCP can slow down and retry. A packet is checked against its peer's limit first, and only traffic within that limit counts against the aggregate rate. Ingress and egress have separate aggregate buckets.

Encrypted UDP packets pass two limits. The first counts each sending address on its own, so one sender cannot use up the listener. The second is one budget for all senders. A sender who forges source addresses can still fill the shared budget and crowd out enrolled peers. Rising **UDP drops** while peers report stalls is the sign. Limit the source on the cloud firewall or router in front of the host.

The per-sender limit keeps one firewall set entry per address, up to 4096 for IPv4 and 4096 for IPv6. The entries do not expire by themselves. The helper empties both sets once a minute, which also resets the per-sender buckets. When a set is full, new senders are held by the shared limit alone. This pilot avoids firewall sets whose entries expire by timer.

### Many users at once

A thousand users need more than a thousand leases. Size these together.

| What | Setting | Note |
| --- | --- | --- |
| Leases | `fortis wireguard set ADDRESS 10.247.160.1`, then `SUBNET_BITS 20`, then `PEERS 1100` | A /24 holds 253 leases. |
| Traffic limits | `UDP_PACKETS`, `UDP_SOURCE_PACKETS`, `PEER_KBYTES`, `TOTAL_KBYTES` | The defaults are for a pilot: 2000 packets and 1024 kbytes a second for everyone together. Users behind one address share `UDP_SOURCE_PACKETS`. |
| HTTPS connections | `fortis env set FORTIS_HTTPS_MAX_CONNECTIONS` | The node accepts 256 connections by default, tunnel and public together. Each connection in use costs about 60 KiB of memory, so 2048 need about 120 MiB. Every tunnel user has an own address, so the per-address limit of 224 does not need raising for them. |
| HTTP workers | Nothing to set | Four workers always run. The node starts more while requests wait and retires them when idle, up to four per processor (at least 8, at most 32). `fortis env set FORTIS_HTTP_MAX_WORKERS` overrides that maximum, and `4` keeps the pool fixed. |

`fortis env set NAME` reads the value from standard input and restarts the node. See the node's [HTTPS limits](https://github.com/FortisNet/node/blob/main/docs/native-https.md) for the ranges. Watch `host` in `fortis wireguard status` while users connect: rising `udpReceiveBufferErrors` or `softnetDropped` mean the host cannot keep up with the packets, and `cpuSoftirqTicks` shows the processor time spent on them.

### Turn it on and check the result

Run these commands as the host administrator. In a Docker lab, use `docker exec CONTAINER fortis ...`. On an installed Alpine host, sign in over SSH as described in the [operating guide](operating.md#reaching-a-host-and-reading-its-logs) and run `doas fortis ...`.

1. Set the address that clients can reach over UDP. Replace the example hostname with yours.

   ```sh
   fortis wireguard set ENDPOINT node.example.org:51820
   fortis service on wireguard
   ```

2. Check the state. When the helper is ready, the JSON includes `interface`, `kernelAvailable`, `listenPort`, `nodeManaged` and `lastFailure`. `lastFailure` is `null`, or the time and reason the previous helper stopped by itself. When the helper is not running, the command prints the public report and writes the reason of the last failure to standard error. `enabled` describes the service preference. `kernelAvailable: null` means the helper has yet to establish kernel support. `kernelAvailable: false` means Linux rejected the WireGuard interface type.

   ```sh
   fortis wireguard status
   fortis wireguard show interfaces
   fortis wireguard show listen-port
   ```

3. Open the node's HTTPS landing page and follow **Node services → WireGuard Protocol**. Open `/wireguard.json` to inspect the same public report as JSON. A newly enabled host may show an empty chart until the first sample.

The **listen port** is the UDP port used inside the host. The **advertised endpoint** is the hostname and port clients use. Docker or a router can translate an external port to a different internal one. If the port mapping changes, update the advertised endpoint as well. The **tunnel address** is the private IPv4 address clients use for HTTPS once connected.

## Add and connect a peer

Use a root shell on Node OS. Substitute the account’s actual device ID and the public key copied from its client.

```sh
fortis wireguard status
fortis wireguard approve "$DEVICE_ID" "$CLIENT_PUBLIC_KEY"
fortis wireguard peers
```

Before the client claims its approval, `fortis wireguard peers` shows a null address. The slot is reserved and the clock is already running. The client claims the slot by sending its public key to the node’s normal HTTPS hostname. Use the bearer token obtained through the usual [device enrollment API](https://github.com/FortisNet/node/blob/main/contracts/openapi.base.yaml). Keep it in a local variable.

```sh
curl --fail-with-body "https://node.example.org/api/v1/wireguard/peers" \
  -H "Authorization: Bearer $DEVICE_TOKEN" \
  -H 'Content-Type: application/json' \
  --data "{\"publicKey\":\"$CLIENT_PUBLIC_KEY\"}"
```

The application can use the same HTTPS request in delegated mode without a separate `fortis wireguard approve` command. Both modes return the same lease fields.

| Response field | What to put into the client |
| --- | --- |
| `address` | The client's own address for its WireGuard interface, including the `/32` prefix. |
| `serverPublicKey` | The public key for the server entry in the client. |
| `endpoint` | The server's reachable UDP address. |
| `allowedIps` | The single private server address to route through the connection. |
| `expiresAtMs` | The lease deadline as milliseconds since the Unix epoch. Use it in the client UI. |

Use the private key the client generated earlier. When using a Linux test client with the official `wg` tool, you can create its key pair with `umask 077; wg genkey > client.key; wg pubkey < client.key` and enter the lease fields in its WireGuard configuration. A successful enrollment means the peer is installed. The first successful handshake confirms the client holds the matching private key.

To verify HTTPS through the tunnel, keep the certificate hostname in the URL and use `--resolve` to direct the connection to the private address. The following example uses the default gateway.

```sh
curl --resolve node.example.org:443:10.247.172.1 https://node.example.org/healthz
fortis wireguard peer "$DEVICE_ID"
```

Look for a recent, nonzero `lastHandshake` and increasing byte counters. If the port is mapped to a different UDP port or the host only accepts clients inside Docker, use the reachable endpoint for that client. The HTTPS hostname and certificate still refer to the node.

### Remove or update a peer

The node application should decide when a client needs a new lease, should disconnect, or should replace its key. Use the following flows for the current API.

| What the application wants to do | What the current API does |
| --- | --- |
| Confirm a lease or recover from a lost enrollment response | Repeat `POST /api/v1/wireguard/peers` with the same public key. A successful retry returns the same address and deadline. |
| Show the device its connection state | Call `GET /api/v1/wireguard/peers/me` to read its counters, handshake and deadline. Show a lease as configured until there is a successful handshake. |
| Keep a lease past its deadline | In delegated mode, send `POST /api/v1/wireguard/peers` with `{"publicKey": ..., "renew": true}` and the key of the current lease. While more than half of the lease time is left, the reply is the unchanged lease. Otherwise the lease gets a full new term from now. The peer keeps its address and its WireGuard session, so the client only stores the new `expiresAtMs`. In operator-managed mode the administrator runs `fortis wireguard renew DEVICE`. |
| Remove the device's peer | In delegated mode, call `DELETE /api/v1/wireguard/peers/me`. The helper removes the kernel peer and its firewall entries and returns success if the lease is already absent. |
| Replace the client's key or obtain a fresh lease | In delegated mode, remove the prior lease, then enroll with the chosen public key and apply the new returned configuration. Expect a short interruption. In operator-managed mode, the administrator revokes the old lease and approves the new key before the device claims it. |
| Change keepalive, the administrator-specified peer endpoint, or a preshared key | Use the host commands in the [administrator reference](#administrator-commands). The current device API supports lease replacement. |

Revocation and a fresh claim can change the assigned address. Reapply every field from the new response. In delegated mode a device that received a fresh lease waits `ENROLL_COOLDOWN` seconds before the next one. The enrollment returns `429` with `Retry-After` until then.

When a device is revoked through the node's device API, the node asks the helper to end that device's lease, in operator-managed mode too. A bearer token that merely expires does not end the lease. Revoke or block the WireGuard lease when the tunnel itself must close immediately.

To end the current lease as the administrator, run:

```sh
fortis wireguard revoke "$DEVICE_ID"
nft list table inet fortis_wireguard
```

An ordinary `revoke` ends the current lease. The delegated application can issue a future lease, so use `block` when access should stay closed until an administrator lifts it.

## Dashboard and statistics

The **WireGuard Protocol** service links to `/wireguard`. The page, `/wireguard.json` and `/wireguard-history.json` are public. They show aggregate traffic, recent handshakes, peer and slot counts, firewall drops by policy, and lease actions. `/wireguard.json` holds the current counters and the current five-minute bucket and is rewritten every five seconds. `/wireguard-history.json` holds the closed buckets and is rewritten once per bucket. The page reads both.

With one or two peers the aggregate traffic is the activity of individual devices. While fewer peers than `PUBLIC_MIN_PEERS` are configured, the public report sets `trafficWithheld` and leaves out received and sent bytes and the count of recent handshakes, in the current figures and in each bucket sampled in that state. Peer and slot counts, drops and lease actions stay. The administrator reads the traffic of each peer with `fortis wireguard peers`. The chart uses five-minute UTC buckets across up to 72 hours. A recent peer completed a handshake in the last three minutes. An omitted bucket means no observation. Current counters can reset when an interface or peer is recreated, so collection calculates nonnegative changes per counter and retains earlier aggregate buckets. The helper checkpoints aggregate history once a minute and on orderly shutdown. Peer history remains in helper memory for the current lease.

The report distinguishes disabled, current samples, stale samples and a kernel that rejects the WireGuard link type. A disabled host can have an unknown kernel capability until the first activation attempt. Kernel byte counters measure tunnel traffic, and firewall drops count packets. HTTPS status, latency and per-route request totals are recorded separately by the node’s service telemetry.

`GET /api/v1/wireguard/peers/me` accepts the normal device bearer token and returns the caller’s peer only. It includes lease settings, successful handshake time, received and transmitted bytes, peer-policy packet drops, and observed five-minute buckets. Use `?page=0` through `?page=35` to walk the last 72 hours in groups of 24 buckets. Page numbers are relative to the current bucket. Administrator-only views add kernel endpoint details.

The dashboard is published by Node OS. A running node serves the host's published files through its HTTPS listener. When the host page server is answering HTTP, it can serve the same files. The **History** selector changes the visible time range. The table has exact bucket values. The latest bucket is still collecting data. The report exposes aggregates such as **configured peers**, **reserved slots** and **recent peers**. A reserved slot may belong to an approval that the client has yet to claim. A configured peer may be idle or waiting for its first handshake.

Inspect the public report and the authenticated report separately when testing a privacy change.

```sh
curl --fail https://node.example.org/wireguard.json
curl --fail -H "Authorization: Bearer $DEVICE_TOKEN" \
  'https://node.example.org/api/v1/wireguard/peers/me?page=0'
```

Both the status command and `/wireguard.json` carry a `host` object with counters the kernel keeps anyway, so reading them adds nothing to the path of a packet: processor time in clock ticks for all processors (`cpuTicks`, of which `cpuSystemTicks` and `cpuSoftirqTicks`, where packet handling and encryption show up), datagrams the host could not take in (`udpInErrors`, `udpReceiveBufferErrors`), packets dropped before any protocol saw them (`softnetDropped`, `softnetSqueezed`), and packets, drops and errors of the tunnel interface. They count from boot or from the creation of the interface. Compare two readings to get a rate.

RX and TX are measured from the node's point of view. RX means the node received tunnel traffic and TX means it sent traffic. Use the CLI to see an individual device ID, peer key or remote endpoint as the host administrator. The public report omits those fields. A helper restart resets the per-peer sample history and may lose aggregate changes since the last checkpoint after a crash. A restart of the application worker alone leaves the host helper and kernel interface in place.

## Administrator commands

In the interactive console, press **9** or move to the **WireGuard** tab with the arrow keys. Scroll the summary and peer list with the up and down keys. Press Enter and type a subcommand without the `fortis wireguard` prefix.

| Subcommand | Purpose |
| --- | --- |
| `on`, `off`, `reload` | Control the managed interface. |
| `status`, `counters` | Read operational state or the aggregate report and history. |
| `peers [PAGE]`, `peer DEVICE [PAGE]` | Inspect approved and active peers. `peers` lists 200 at a time: page 0 is the first 200. Also available while the service is off. A peer detail includes its observed and configured endpoint and its statistics history. |
| `approve DEVICE PUBLIC_KEY`, `revoke DEVICE` | Reserve or remove an expiring peer lease. |
| `renew DEVICE` | Give a claimed lease a full new term without disconnecting the peer. Does nothing while more than half of its time is left. |
| `block DEVICE`, `unblock DEVICE`, `blocked` | Manage operator overrides to application enrollment. `revoke` and these three also work while the service is off. |
| `keepalive DEVICE SECONDS` | Set the server-side keepalive interval. Zero clears it. |
| `peer-endpoint DEVICE IP:PORT` | Set the peer endpoint using numeric IPv4 or bracketed IPv6. WireGuard can learn a new endpoint from authenticated traffic. |
| `preshared-key DEVICE FILE\|off` | Install an optional preshared key from an absolute root-owned mode-0600 file, or clear it. Configure the same secret on the client. |
| `set-server-key [FILE]` | Generate a server key or import a root-owned mode-0600 key file while the tunnel is off. Clients need the new server public key. |
| `set OPTION VALUE` | Set the advertised endpoint, tunnel address, listen port, peer limit, lease time, traffic caps, delegation, enrollment pause, public minimum or firewall mark. Use the suffixes from the settings table. |
| `show FIELD` | View `interfaces`, `public-key`, `listen-port`, `fwmark`, `peers`, `endpoints`, `allowed-ips`, `latest-handshakes`, `transfer` or `persistent-keepalive`. |

Use `fortis help` to find the commands at the host shell. In the **WireGuard** tab, press Enter and type `status`, `peer DEVICE`, or another subcommand, then press Enter again to return after reading its output. Press `q` to leave the console. On the **Services** tab, move to **WireGuard Protocol** and use Space to turn it on or off. The same setting is available as `fortis service on wireguard` and `fortis service off wireguard`.

```sh
# Read the configured limits and the current peer inventory.
fortis wireguard status
fortis wireguard counters
fortis wireguard peers
fortis wireguard peer "$DEVICE_ID" 0

# Delegate enrollment to the node and change the default lease length.
fortis wireguard set NODE_MANAGED 1
fortis wireguard set LEASE_SECONDS 3600
```

Changing `LEASE_SECONDS` applies to future approvals. Existing leases retain their deadlines. Lowering `PEERS` below the number of saved leases keeps those leases and refuses new approvals until enough have ended.

`ENDPOINT`, `PEERS`, `LEASE_SECONDS`, `NODE_MANAGED`, `ENROLL_COOLDOWN`, `PUBLIC_MIN_PEERS` and the four rate limits (`UDP_PACKETS`, `UDP_SOURCE_PACKETS`, `PEER_KBYTES`, `TOTAL_KBYTES`) take effect in the running helper within a few seconds, and peers keep their sessions. For a rate limit the helper rewrites the affected firewall rules in one transaction. `ADDRESS`, `SUBNET_BITS`, `PORT` and `FWMARK` belong to the interface. Changing one of them restarts the helper, and clients establish a fresh handshake. `set` checks the whole configuration each time, so when widening the subnet set `ADDRESS` first, then `SUBNET_BITS`, then `PEERS`.

While the service is off, `peers`, `blocked`, `revoke DEVICE`, `block DEVICE` and `unblock DEVICE` work on the saved leases directly, so access can be ended before the service is turned on again. `peers` then lists the device, key, deadline and whether the lease was claimed. To remove a device immediately and prevent it from re-enrolling in delegated mode, use `fortis wireguard block "$DEVICE_ID"`. Use `fortis wireguard unblock "$DEVICE_ID"` when the node application may issue it a new lease.

The managed interface derives allowed addresses from leases and permits HTTPS to one host address. The packaged `wg` command provides native configuration-file management and key generation for separately administered interfaces. Private and preshared key values are kept in root-owned files.

The server key and lease records are root-only under `/var/lib/fortis/state/wireguard`. A node update or restart leaves the helper running. On a helper restart it rebuilds the interface from unexpired records and reuses the same server key. All saved peers go in with one WireGuard call and one firewall transaction. If the kernel refuses that, the helper installs them one by one and sets aside only the one it cannot install. Clients establish a fresh handshake, and per-peer counters start over. The kernel checks each packet against the lease deadline even when the helper is paused. Keep the host clock synchronized. The kernel rule compares against the wall clock. The helper also counts each lease on the clock that cannot be set, and removes the peer when either clock says the lease is over, so setting the wall clock back does not lengthen a lease while the helper runs. The helper removes the expired peer and frees its slot. Revoke the WireGuard lease explicitly when removing a device’s access immediately. Rotating or revoking an API bearer token changes API authentication, while a previously approved WireGuard lease has its own expiry.

Forwarding through the tunnel is blocked. There is no default route, NAT, internal network routing, or IPv6 tunnel addressing in this pilot. Keep `/etc/nftables.nft` and the dedicated WireGuard table under host control. A reload of the full firewall removes the WireGuard table. On a disk image the host firewall then drops tunnel traffic. In a container no other table filters the interface, so the helper guards it itself: once a second it reads its input chain, and if the chain no longer limits the tunnel to HTTPS from leased addresses it takes the interface down, stops, and the supervisor starts a helper that rebuilds the interface and the rules from the saved leases. Every five seconds it also checks that each installed peer still has its map entries and its chain with the deadline rule, and stops the same way if one is missing. Up to about a second can pass between the loss of the table and the interface going down. Expect about ten seconds without the tunnel, and clients establish a fresh handshake. A tool that does not answer is tried again, and the helper stops after three failed readings in a row.

The helper handles a problem with one peer without disconnecting the others when it can confirm that nothing of that peer is left. If the kernel or the firewall refuses a peer during enrollment, the helper removes the peer, the request returns `503`, and the lease stays an unclaimed approval with its deadline unchanged, so the client can retry. If the removal cannot be confirmed, the helper takes the interface down and restarts as above, because a peer without its firewall entries must not stay. If a saved lease record is malformed at start, the helper writes it to `/var/lib/fortis/state/wireguard/peers.rejected`, names that file in the log and restores the other leases. `fortis wireguard status` reports configuration and lease counts. Use a tunnel HTTPS request and the firewall counters to check reachability.

## Debug an installation

Start with the public HTTPS listener so you can identify which part is failing. Substitute the node's URL. For a local Docker lab, use its generated CA file with `curl --cacert`.

```sh
curl --fail https://node.example.org/healthz
curl --fail https://node.example.org/wireguard.json
fortis wireguard status
```

Then use the symptom to choose the next check.

| Symptom | What to check |
| --- | --- |
| The HTTPS landing page works but `/wireguard` returns 404 | Compare the installed node version in `fortis status` with the build you intended to deploy. Both the Node OS image and the node binary need the WireGuard dashboard support. |
| The dashboard says disabled | Run `fortis wireguard status`. Set a valid endpoint and enable the service. On Docker, confirm you targeted the Node OS container with `docker exec`. |
| The dashboard reports unsupported kernel | Run `uname -r` to identify the Linux kernel seen by Node OS. The Linux host or Docker Desktop VM must support the WireGuard interface type. Installing `wg` supplies the control tool. A missing `NET_ADMIN` capability is a different failure: the orchestrator log says that Linux refused to create the interface, and the dashboard reports unavailable statistics. |
| Enabled but statistics are unavailable or stale | Run `fortis wireguard status` and read `lastFailure` or the message on standard error. Inspect the orchestrator log, then check `ip link show dev fortis-wg0` and `nft list table inet fortis_wireguard` as root. Look for a subnet collision, missing `NET_ADMIN`, a port conflict, or firewall rules that were reloaded. |
| Peer entry has a null address | The approval is waiting for a successful HTTPS claim. Compare the device identity and public key used for approval with the values the client is submitting. |
| Claim returns 401 or 429 | Refresh the normal device token for 401. For 429, wait for the device quota or the enrollment pause (`WIREGUARD_ENROLL_COOLDOWN`) using the response's `Retry-After`. |
| Claim returns 403 | Check whether this device and key need operator approval, whether its prior approval expired, or whether the device is blocked. The client can inspect the HTTPS response even when its tunnel has yet to connect. |
| Claim returns 409 or CLI says `FULL` | Check the slot count and existing keys. A pending approval occupies a slot. `WIREGUARD_KEY_IN_USE` identifies a conflicting key in delegated enrollment. |
| Claim succeeds but the handshake stays at zero | Confirm the client used the latest server public key, the matching client private key, the advertised UDP endpoint and, if configured, the same preshared key. Check UDP publishing, the cloud firewall, and the Docker network. A silent UDP attempt has no reliable enrollment status. |
| Handshake succeeds but tunneled HTTPS fails | Confirm the client has the returned `/32` and routes the server's private address through WireGuard. Use the certificate's hostname, the correct HTTPS port and the correct CA. Then check lease expiry and firewall drops. |
| Small HTTPS requests work but bigger transfers stall | Compare `peerDrops` and `aggregateDrops` before and after the request using `fortis wireguard counters`. Review each traffic cap. A higher cap also increases the traffic a tunnel can deliver to the shared node. |

For the host-side details, these commands inspect the active state without changing it.

```sh
fortis wireguard show listen-port
fortis wireguard show latest-handshakes
fortis wireguard show transfer
fortis wireguard show allowed-ips
ip -4 addr show dev fortis-wg0
nft list table inet fortis_wireguard
```

In Docker, read the supervisor's output with `docker logs --tail 100 CONTAINER`. On Alpine, use `doas tail -n 100 /var/log/fortis-orchestrator.log`. A kernel or firewall startup failure is a host error. A request refused before it reaches the helper should be investigated using the HTTPS response and node logs. Keep device tokens and private key files out of shared diagnostic output.

## Local Docker test

### 1. Build the node and Node OS

Put both checkouts in the same parent directory. Start Docker and open a terminal in that parent directory. You need Python 3, Make, OpenSSL and curl. Check that Docker reports a server and identify its architecture.

```sh
docker version --format '{{.Server.Arch}}'
```

For `arm64` use `ARCH=aarch64`. For `amd64` use `ARCH=x86_64`. The example uses ARM64. Use a fresh version label for each distinct local build so that the host can identify it as a new release.

```sh
ARCH=aarch64
VERSION="local-wireguard-$(date -u +%Y%m%dT%H%M%SZ)"
ROOT="$PWD"
(
  cd "$ROOT/node" &&
  { python3 scripts/native_release.py --check-inputs || make lean-verify; } &&
  ./scripts/build-native-release.sh "$VERSION" "$ARCH"
)
RELEASE="$ROOT/node/dist/native-releases/$VERSION/$ARCH"
ls "$RELEASE/fortis-node" "$RELEASE/manifest"

cd "$ROOT/node-os"
./image/build-dev-image.sh fortis-node-os:wireguard-dev
```

### 2. Run the full tunnel smoke test

From the Node OS checkout, run this with the same `RELEASE` variable.

```sh
python3 tests/wireguard_smoke.py --image fortis-node-os:wireguard-dev \
  --release "$RELEASE"
```

The test creates a local release signing key and certificate authority, installs the signed executable, then creates a client in a second Docker network namespace. It proves the full path with a real WireGuard handshake and HTTPS certificate validation. It checks peer privacy, the slot cap, HTTPS-only access, traffic limits, public HTTPS, restart recovery, expiry while the helper is paused, delegated enrollment and removal, operator overrides, the terminal console, and server-key rotation. The test removes its temporary containers and volumes when it finishes. A completed test exits with code zero. For failures, it prints the host logs and the firewall check before cleanup.

Run the same script again with `--ipv4-exit` to load the native firewall
in an isolated test namespace. This scenario checks a controlled HTTP
and DNS responder on a separate uplink, source NAT, and an open TCP
connection across revocation, address reuse, expiry, exit disable, and
firewall reload. Before serving clients, test real public egress and
path MTU on the dedicated VM with a controlled responder.

### 3. Check a connection against a running Docker lab

Use this when WireGuard is already enabled in a development lab. Pass the
Node OS container name, its published loopback HTTPS origin, and the lab's
CA certificate. The client container needs to reach the advertised WireGuard
UDP endpoint. On a custom bridge, pass `--network NETWORK`. If the
advertised address is for clients outside Docker, use `--endpoint HOST:PORT`
with the UDP address reachable from that bridge.

```sh
python3 tools/test-wireguard.py \
  --host fortis-wg-manual-node \
  --url https://127.0.0.1:18443 \
  --ca-file ./build/fortis-wg-manual-ca.pem
```

The script creates a separate client container and generates a key pair with
`wg` inside it. It enrolls a temporary development device, approves the
public key with `fortis wireguard approve`, and obtains the lease over HTTPS.
It then routes an HTTPS health check through the new tunnel and checks the
peer's successful handshake and byte counters. It revokes the temporary
peer and device and removes its client container. Existing peers and the
Node OS container are left running. The public dashboard may hide the
transfer totals under its minimum-peer privacy rule. The test reads its own
authenticated counters.

### 4. Leave a dashboard and console running for manual checks

The development lab is convenient for a browser walkthrough. These commands use the development-only unsigned installer on a disposable loopback host. The full test above uses a signed release.

```sh
python3 tools/dev-lab.py --name fortis-wg-manual up --port 18443 \
  --image fortis-node-os:wireguard-dev
python3 tools/dev-lab.py --name fortis-wg-manual update --release "$RELEASE"
docker exec fortis-wg-manual-node fortis wireguard set ENDPOINT 127.0.0.1:51820
docker exec fortis-wg-manual-node fortis wireguard set NODE_MANAGED 1
docker exec fortis-wg-manual-node fortis service on wireguard
python3 tools/dev-lab.py --name fortis-wg-manual status
```

Open [the dashboard at port 18443](https://127.0.0.1:18443/wireguard) and then run the console command below. This lab publishes HTTPS on loopback. The placeholder UDP endpoint is enough to inspect the empty dashboard, service switches and CLI. The full smoke test configures a second container to exercise live peer traffic.

```sh
docker exec -it fortis-wg-manual-node fortis
```

Press **9** for WireGuard, then Enter and type `status`. On your computer, copy the lab CA and use it to verify local HTTPS. The CA file is the public test certificate authority, which is expected to be unfamiliar to a browser until trusted locally.

```sh
docker cp fortis-wg-manual-authority:/shared/tls/ca.pem ./build/fortis-wg-manual-ca.pem
curl --fail --cacert ./build/fortis-wg-manual-ca.pem \
  https://127.0.0.1:18443/wireguard.json
```

Leave the lab running while you try the commands. When you are done with this disposable lab, remove its containers and test data with `python3 tools/dev-lab.py --name fortis-wg-manual down`. See the [manual node build and upload guide](manual-node-debug-test.md) for the longer walkthrough, including the SSH workflow.
