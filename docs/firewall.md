# Firewall observations and request history

Node OS publishes a firewall page at `/firewall`. Anyone can read the
masked HTTP report at `/firewall.json` and the aggregate kernel counter
report at `/firewall-kernel.json`. The public Node OS landing page links to
the firewall page. The running node serves the same reports from its
read-only host publication directory. A current Node OS and node release
are needed for the full feature. The HTTP setup page server can serve
already published reports while the node is stopped.

## Kernel connection observations

The disk image starts in **observe mode**. The kernel counts new inbound
TCP SYN packets and separately counts packets above the per-source and
host-wide thresholds. A retransmitted SYN can count again. In observe
mode both thresholds can count the same packet and the firewall applies
its normal accept policy. The enforcement profile drops over-limit
traffic. The per-source rule runs first, so packets it drops do not
reach the host-wide rule. Existing connections, loopback health checks
and SSH follow their existing paths.

The [nftables rules](../image/files/nftables.nft) define the rates, burst
allowances and per-source state limits. Counters are cumulative since
the rules were loaded. The public kernel report shows the loaded mode,
threshold crossings, and dropped SYN packets. Docker deployments manage
packet policy on the Linux host or at the network edge.
[nftables meters](https://wiki.nftables.org/wiki-nftables/index.php/Meters)

### Opt in after measuring peak traffic

On a disk-image host with the current FortisNet firewall loaded, review
the limits against real peak traffic, shared-IP users and reconnect
bursts before enabling enforcement. These commands apply the profile in
one nftables transaction and then make the selection persistent across
reboots.

```sh
doas nft -c -f /usr/share/fortis/firewall-enforce.nft
doas nft -f /usr/share/fortis/firewall-enforce.nft
doas install -m 0644 /usr/share/fortis/firewall-enforce.nft /etc/fortis/firewall.d/10-enforce.nft
```

To return to observe mode, remove the saved profile and apply its
live rollback. Both profiles update the FortisNet web-traffic chain and
leave the rest of the loaded firewall intact.

```sh
doas rm -f /etc/fortis/firewall.d/10-enforce.nft
doas nft -f /usr/share/fortis/firewall-observe.nft
```

The updated mode appears when Node OS next samples the kernel. Keep
administrator access available while testing a new threshold.

## Public HTTP statistics

Public statistics use 15-minute windows. For each window the keeper
generates a fresh private key from the operating system and derives
source labels with HMAC-SHA-256. The page publishes up to 20 eligible
labels. It includes sources with at least 20 observed requests and
rounds their published counts down to a multiple of five. Labels are pseudonyms.
Timing and traffic patterns can still allow correlation.

The page shows the time of the last snapshot, received HTTP events and
HTTP 429 or 503 responses within the current window. Those totals are
independent of the administrator history ring. Up to 4,096 distinct
sources can accrue a per-source count in one window. New sources beyond
that bound still count toward the aggregate and are included in the
unattributed-source count. Loopback request events stay in the
administrator history.

New node releases also report cumulative audit delivery drops and early
HTTP 429 or 503 refusals. The early counters include native HTTPS
rate-limit, upload and admission refusals, plus plain HTTP connection
queue refusals. They are separate from completed request totals and
carry their own last-observed time. The keeper accumulates the node's
cumulative samples across node restarts while the keeper itself stays
running. Missing samples remain marked unavailable. A full channel can
delay the latest sample, and a crash can lose the final unsent counts.
TCP connections rejected before an HTTP response are outside these
HTTP counters. [Collector bounds](../orchestrator/firewall.cpp)

The keeper reads audit events in bounded batches. Public reports pass
through a bounded local socket to a separate writer process. If the
writer is delayed, the reports can show an older snapshot while the
keeper continues to handle lifecycle commands and administrator queries.
The snapshot timestamp shows the age of the public report.

## Administrator inspection

Run as a host administrator. On a disk-image host, use `doas fortis`.
On a Docker host, run the command inside the Node OS container as root.

```sh
fortis firewall
fortis firewall 192.0.2.42
fortis firewall 192.0.2.42 BEFORE_CURSOR
```

The first command returns up to 100 ranked sources in the retained
history. With an IP, it returns up to 256 request records per page.
Use the response's nonzero `nextBefore` value for the next older page.
If records expire while paging, the result reflects the remaining
history. The record fields are observation time, HTTP method, response
status and registered route template. Unmatched and unparsed requests
use fixed labels. The IP is the node's direct socket peer. For a
proxied deployment, use edge telemetry to see the original source.

In the interactive console, press **8** for **Firewall** or use Left
and Right to select it. Use Up and Down to choose a source and Enter
to open it. Scroll with Up and Down. Press **N** for an older page,
**P** for the previous page and **B** to return to the source list.

The administrator history stays in keeper memory for up to 15 minutes
and at most 16,384 records. A keeper restart clears it. The private
query uses the administrator's local keeper socket. Raw IPs, route
templates and the HMAC key stay off the public reports. Request path
parameters, query strings, headers, request bodies, credentials and
device identifiers are never captured by this audit channel.

## Capacity and rollout

Use observe mode to measure typical peak connection rates before
enforcing limits. Include shared-IP clients, reconnect bursts and
certificate renewal in your tests. Monitor accepted and refused
traffic, latency on wallet reads, host CPU and memory, and whether the
loopback health probe stays responsive. Test realistic peak requests
per second, concurrent connections and expensive request mix. Monthly
active-user counts alone cannot establish node capacity.

For an internet-facing deployment, use hosting or ISP mitigation for
traffic that could saturate the host's network link. The node still
enforces handshake and device quotas, and the host reports kernel
threshold observations. [NCSC upstream defences](https://www.ncsc.gov.uk/collection/denial-service-dos-guidance-collection/preparing-denial-service-dos-attacks1/upstream-defences)

## Local verification

From the Node OS checkout on Linux:

```sh
make build/native-controller build/firewall_test
./build/firewall_test
FORTIS_NATIVE_CONTROLLER="$PWD/build/native-controller" python3 tests/native_update_test.py \
  NativeUpdateTest.test_firewall_masks_public_peers_and_pages_private_requests \
  NativeUpdateTest.test_console_keyboard_navigation_and_commands \
  NativeUpdateTest.test_page_server_serves_challenges_and_nothing_else
```

On a disposable Linux network namespace with nftables installed, run
`nft -c -f image/files/nftables.nft` to validate the policy before loading it.
From the node checkout, the HTTPS integration test launches the node with
inherited listeners and an audit socket. It verifies that the isolated
health listener responds while uploads reach the ingress limit, then checks
that the node reports the extra upload's HTTP 503 on the audit channel.

```sh
make build/fortis_node build/incoming_https_fixture
python3 tests/incoming_https_test.py build/fortis_node --handoff-binary build/incoming_https_fixture
```
