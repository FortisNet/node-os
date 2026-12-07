# Three-second HTTPS maintenance cache

A cache is a temporary copy of a response. When Node OS needs to stop the
node for an update or rollback, it can briefly answer an eligible public
request with that copy. For example, a copy fetched one second before
handover has at most two seconds left. Reading it again cannot reset
the clock. The lifetime is measured from the start of the controller's
capture request, so the capture itself spends part of those three
seconds.

Use this guide for HTTPS handover, host memory budgets and diagnostics.
For the TLS policy shared with the running node, including how to verify
the handshake during an update or rollback, see
[Inbound HTTPS policy](https-policy.md#verify-a-staged-endpoint).
The running node's service caches, including how it handles wallet reads
and stale prices, are covered in the
[node caching guide](https://github.com/FortisNet/node/blob/main/docs/caching.md).

- [Operator controls](#check-the-defaults-or-turn-it-off)
- [Connection and RAM budgets](#set-the-maintenance-https-connection-ceiling)
- [Counters and diagnostics](#read-the-homepage-counters)
- [Request and response eligibility](#what-counts-as-the-same-request)
- [Capture, expiry, and rollback](#how-the-memory-limit-and-https-handoff-work)
- [Examples and risks](#walk-through-four-common-cases)
- [Docker verification](#repeat-the-docker-test)

## Check the defaults or turn it off

The default is **ON**, with a **3-second** maximum lifetime and a **100 MB**
cache ceiling. Node OS currently needs a single slot capped at **64 KiB**.
The Node OS homepage and `/node.json` display the current setting and the
factory defaults.

If the container is named `fortis-node`, run these commands from your computer.

```sh
docker exec fortis-node fortis cache status
docker exec fortis-node fortis cache off
docker exec fortis-node fortis cache on
docker exec fortis-node fortis cache stats
docker exec fortis-node fortis cache purge
docker exec fortis-node fortis cache connections
docker exec fortis-node fortis cache connections 64
```

Status reports a line such as
`on (3 s TTL; default on; 100 MB ceiling; 64 KiB slot)`.
The choice survives a restart. The contents live in memory and disappear
when the keeper exits.

`cache purge` clears the current copy immediately when the command holds
the update lock. It leaves caching enabled, so the next eligible capture
can fill the slot again. Turning it off clears the seed, stops the
responder and disables the candidate-exit watch. Turning it on permits
future captures. It does not immediately fetch a document.
`cache stats` reads current counters directly from the keeper even while
an update holds the lock. The TTL and body limit are implementation
constants. The host settings for this cache are the on/off preference
and the connection ceiling.

## Set the maintenance HTTPS connection ceiling

The default is **10,240** concurrent connections. The accepted range is
**1 to 10,240**. `fortis cache connections` prints the current setting.
Add a count to save a new value on the host volume. The next maintenance
responder uses it. For example, `fortis cache connections 10240` restores
the default. The Node OS homepage shows the configured maximum beside
the disk tag and labels it as the maintenance limit. The live node's
regular HTTPS limits belong to the node program.

The responder shares one immutable body across cache hits. Connections
have an 8 KiB request-header limit and bounded socket buffers. A silent
socket is closed after 750 ms. Once TLS input arrives, including input
waiting in the kernel while the responder advances other sessions,
the handshake can use up to two seconds measured from accept. After
TLS, the responder allows up to
750 ms to read the headers and up to 750 ms to write the reply, both
inside the same two-second limit. Individual reads and writes do not
restart the stage deadlines. A single 750 ms deadline previously closed
connections during TLS in a synchronized burst, even though the
responder had room for every socket. The staged deadlines leave room
for that handshake work while bounding how long each socket can stay
open.

TLS and socket state require memory per connection. When it starts a
maintenance responder, Node OS calculates its budget again. Use the
effective number below to estimate admitted connections. The configured
ceiling remains saved across launches.

| Available at launch | Configured ceiling | Effective slots | Responder limit |
| --- | --- | --- | --- |
| 60 MiB | 10,240 | 0 | Skipped |
| 100 MiB | 10,240 | 144 | 50 MiB |
| 100 MiB | 64 | 64 | 40 MiB |
| 2,624 MiB or more | 10,240 | 10,240 | 1,312 MiB |

1. Read Linux's estimate of available RAM (`MemAvailable`). Compare it
   with the headroom under the responder's visible parent cgroup
   limits (`memory.max` and `memory.high` minus `memory.current`).
   Use the smallest amount.
2. Allow the responder to use at most **half** of that amount. Reserve
   32 MiB for the responder and 128 KiB for each connection slot.
   Round down to the number of whole slots that fits and apply the
   configured connection ceiling. For example, with 100 MiB available
   and the default ceiling, the responder gets 50 MiB and 144 slots.
3. If the sample is unavailable or a single slot does not fit, skip
   the optional responder and continue the update or rollback. With
   ample headroom and the default ceiling, the upper bound is 1,312 MiB.

The resulting limit is applied to the responder's cgroup. It is a ceiling,
and memory is allocated as needed. The sample is taken once per launch.
During that session, the kernel enforces the chosen cap. Another process
can still increase its memory usage after the sample. Linux socket and
backlog limits also affect how many connections can be served.

## Read the homepage counters

Select **Caching** on the landing page to open the public `/cache`
summary. A blue tick and **Healthy** mean that caching is enabled,
HTTPS has a valid certificate, cache statistics are available and the
host reports capacity. The responder starts on demand. **Off** means
the preference is disabled. **Waiting** means a prerequisite is
unavailable, with the reason shown on the summary page.

| Display | Meaning |
| --- | --- |
| Cache requests | Complete HTTP request headers classified by the maintenance responder, split into hits, eligible misses, and bypasses. Normal live-node requests are outside these counts. |
| Cached response memory | Bytes of public response body still held in the keeper and responder. It excludes TLS state, connection buffers and transient serialization. |
| Expired responses | Copies retired by the responder's timer. `/node.json` also exposes keeper seed expirations, manual purges, and active and peak maintenance connections. |
| Maintenance HTTPS budget | The budget and permitted connection count for a responder started at the current headroom. The active limit appears separately while a responder runs. `fortis cache status` shows the next budget, and `fortis cache stats` shows the active limit and the headroom measured at its launch. |
| Memory in use | Docker cgroup v2 memory for the whole Node OS container and its children, including the live node. On a machine, this is system RAM minus Linux's estimate of available RAM. The display names the scope. The separate machine tag shows total RAM. |

The homepage and `/node.json` use the most recent controller report.
The keeper's counters accumulate across maintenance sessions and reset
when the keeper restarts. Purging the body keeps the counters. Failed
TLS handshakes, incomplete or oversized headers, and connections that
were never accepted do not contribute to the request total.
`fortis cache stats` reports deadline closures separately as
`tls_timeouts`, `header_timeouts`, and `write_timeouts`. The TLS counter
also includes silent sockets that never started a handshake. These
counters do not count all possible transport failures. A hit is counted
at lookup, so a client that disconnects before the write completes
can still increment the counter.

For machine-readable data, look under `host.maintenanceCache` in
`/node.json`. The configured cap is `maxHttpsConnections`.
`effectiveHttpsConnections` and `responderMemoryLimitBytes` refer to
the next launch, using `availableMemoryBytes`. The live values are
`activeResponderConnectionLimit` and `activeResponderMemoryLimitBytes`.
Idle active fields are zero. The host's overall use is
`machine.memoryUsedBytes`, with its scope in `machine.memoryUsedScope`.

In `fortis cache stats`, `seed_bytes` is the keeper's body and
`responder_bytes` is the responder's body. `seed_remaining_ms` reports
the seed's remaining lifetime, with zero for no usable time. A zero
`memory_limit_bytes` with zero `connection_limit` means no responder is
currently running. Check `fortis cache status` for the next computed
budget. To compare a single operation, record counters before and after
it and subtract rather than reading the totals as counts for that update.

## What counts as the same request

The allowlist contains one real public route today, `GET /node-features.json`.
The host name and port must match the configured HTTPS authority. The
request must use the exact path and have no query string. The response is
shared public feature information, and the live node explicitly permits
caching it through `Cache-Control: public, max-age=60`. Node OS applies
the shorter of its three seconds and the response's own limit.

| Request during maintenance | Behavior |
| --- | --- |
| Same public GET with a fresh entry | HTTPS `200`, with `X-Fortis-Cache: HIT` and `Age` in seconds |
| Same public GET after expiry | Eligible miss |
| Same path with authorization, cookies, a query string, a range, or a conditional header | Bypasses the cache |
| Request with `Cache-Control: no-cache`, `Cache-Control: no-store`, or `Pragma: no-cache` | Bypasses the cache |
| AI conversation, wallet balance or sync, health check, transaction, or any write | Bypasses the cache, regardless of request headers |

When the maintenance listener is active, a bypass or miss gets HTTPS
`503 Service Unavailable` with `Retry-After: 1`. When no fresh copy is
available at the start of handover, the maintainer leaves the socket to
the normal handover path. Once the node accepts connections again, it
answers requests directly. A cached response sends
`Cache-Control: no-store` so the client or another intermediary does
not extend its lifetime. `Age` is whole elapsed seconds since
capture began. A hit leaves the deadline unchanged.

The live wire rule is deliberately narrow. The request line must be
`GET /node-features.json HTTP/1.1` with one matching `Host` header.
Hostname case does not affect matching. When the configured authority
has no explicit port, the parser also accepts an explicit `:443`.
Optional headers accepted by the matcher are `User-Agent`, `Connection`,
`Accept` with exactly `*/*` or `application/json`, and
`Accept-Encoding` with exactly `identity`. Other headers bypass, including
custom tracing headers, even if they are harmless on the live API.
A trailing slash, `HEAD`, HTTP/1.0, an alternate hostname, or
`Accept-Encoding: gzip` also cannot produce a hit.

At capture, the live response must be HTTP 200, have a nonempty body
at most 64 KiB, and have `Content-Type: application/json` or
`application/json; charset=utf-8`. Its cache directive must have the
exact form `public, max-age=N` with a positive integer. For example,
`public, max-age=1` gives at most one second, and
`public, max-age=60` gives at most three. Additional directives and
missing or duplicate cache-control fields make the response ineligible.
The outbound reader also rejects a response for capture if it carries an
`Age`, `Vary`, `Set-Cookie`, `Content-Range` or `Content-Encoding`
header, or trailers.

## Follow a request through the two repositories

1. **During normal operation**, Node OS holds the public listening socket
   and the running node accepts HTTPS from it. A wallet asking for a spot
   price reaches the node's API. The node checks access, looks up data by
   canonical asset ID and currency, and builds the reply. It can reuse a
   quote even across different requests that contain the same asset and
   currency.
2. **During an update or rollback**, the temporary HTTPS responder checks
   the method, authority, exact path and headers before looking up its
   one public copy. It uses a monotonic clock for the deadline so a
   system clock adjustment cannot extend the entry. An expired entry
   produces the same behavior as a missing entry.
3. **After handover**, the keeper stops the responder before the next
   worker accepts public HTTPS. Live requests then use the node's own
   service-data policies again.

The two cache layers have separate limits. The 100 MB ceiling in this
guide applies to host response caching. The node has its own fixed-size
tables and persistent stores. For example, enabling the node's optional
split price store enables a fixed-slot quote cache. Find the exact
lookup and eviction rules in the
[node caching guide](https://github.com/FortisNet/node/blob/main/docs/caching.md).
Node OS expires its HTTPS copy directly. The live node runs its own
housekeeping for provider and authorization caches inside its process.

## How the memory limit and HTTPS handoff work

1. The controller makes an anonymous, certificate-verified request to
   the running node on loopback with a 300 ms request deadline. It also attempts
   capture on a healthy running-node supervisor tick, just before a
   planned stop, and during candidate observation. An ineligible
   response clears the seed on the normal capture path. A control or
   capture exception can leave a previous seed until its original
   deadline. A response carrying
   a cookie, a variation, an upstream age, an encoding, a private cache
   directive, or an error is ineligible. Readiness and signed update
   checks take their ordinary live paths.
2. The keeper saves only one public response. A newer accepted capture
   replaces it, like writing over one slot in a ring. Timers remove the
   keeper's seed and the responder's lookup copy at expiry, even when
   nobody is making requests. A hit already being written holds a
   reference until that write finishes or its connection times out.
   A successful handoff clears the slot. The bounded response size and single-entry design keep it below
   the 100 MB ceiling. Each decoded body copy is at most 64 KiB,
   so the two reported body copies together are bounded by 128 KiB.
   Temporary transfer and encoding buffers are separate from that
   counter. There is no cache fill toward 90 MB or memory-pressure
   eviction at that threshold.
   The keeper passes one bounded copy through an anonymous memory file
   when starting the HTTPS responder. This file lives in RAM. Incoming
   request headers are capped at 8 KiB, and each open connection has a
   short deadline. The process memory limit covers TLS and in-flight
   connections as well as the public copy.
3. If a fresh entry exists when the old worker exits, the keeper starts
   an unprivileged maintenance HTTPS responder on the already-open
   port. The responder gets the selected certificate generation and a
   temporary in-memory copy. It can keep serving during private
   readiness checks. The saved maintenance ceiling governs how many
   connections the responder may accept.
4. The keeper stops the responder before enabling the next public
   worker. Normal traffic goes directly to the node, keeping the same
   certificate and original client address. If a candidate crashes during
   observation, the keeper can start the responder as soon as it detects
   the exit. This saves the time the controller might otherwise spend
   waiting for a failed live health probe.

## Walk through four common cases

1. **Quick signed update.** The controller starts fetching the public feature
   document at time 0 and the old node exits at 0.8 s. The responder
   starts with about 2.2 s left at most. An eligible request at 1.6 s
   can get a hit with `Age: 1`, provided the responder still owns the
   socket. At 3.0 s the same request is a miss if the responder is still
   running. The next ready node can take over before either request.
2. **Slow drain or failed capture.** If the old worker takes longer than
   the seed has left, or the controller cannot verify the loopback
   certificate or capture an eligible response, the host might have no
   usable seed when the worker exits. There is no replay fallback in
   that case. Clients can see a wait, timeout or connection failure
   during handover. The documented HTTP 503 with retry advice applies
   when the maintenance responder itself receives the request.
3. **Failed candidate.** During post-promotion observation, the controller
   refreshes the seed from the currently serving candidate after a
   successful readiness check. If the candidate exits and a seed is
   still usable, the keeper can launch the responder before the controller
   finishes noticing the failure. A hit can therefore describe the
   candidate's public features for the remaining TTL. Use the live
   readiness and release records to tell which binary is serving.
   Rollback uses the compatible previous executable and its live storage
   path. [Rollback and database recovery](releases.md#rollback-and-database-recovery)
4. **Same URL, different request.** During an active responder session,
   the first command below can hit while the other two bypass. Use the
   actual configured hostname and port and a trusted CA. Run these
   commands from a terminal separate from a controlled test update.

   ```sh
   base=https://node.example.test:8443
   ca=/path/to/test-ca.pem
   curl --http1.1 --cacert "$ca" -i "$base/node-features.json"
   curl --http1.1 --cacert "$ca" -i -H 'Cache-Control: no-cache' "$base/node-features.json"
   curl --http1.1 --cacert "$ca" -i "$base/node-features.json?view=full"
   ```

   Treat `X-Fortis-Cache: HIT` as the proof of replay. On a live node,
   all three commands follow normal routing, so a plain 200 says nothing
   about the maintenance cache. Use the Docker smoke test below when
   the transition window is too short to inspect manually.

## Understand the limits and failure modes

| Situation | Effect |
| --- | --- |
| Body expires during a write | New lookups cannot hit. A connection that already matched can finish writing its snapshot within the connection deadline. |
| Responder has no remaining fresh body | It can still return a small 503 until it stops. Its process also has a 120-second lifetime limit. |
| Current memory is already high | The next responder gets fewer slots or is skipped. The cache does not reclaim memory from the live node, its database or another container. |
| Memory pressure increases after launch | The responder's cgroup cap stays fixed for the session. The launch sample cannot guarantee future system headroom or prevent all OOM conditions. |
| Many slow TLS clients arrive together | The accepted slots and deadlines bound responder work. The kernel's backlog, file descriptors, CPU and network can limit observed concurrency below the configured ceiling. |
| Wallet or AI request arrives during the gap | The responder cannot answer it from this cache. If it returns 503, retry safe reads according to client policy. A cache response gives no information about whether an earlier write committed. |
| Public data or TLS settings change | A seed for a different HTTPS authority cannot launch. A capture or responder setup failure can leave the maintenance gap without replay. |
| Keeper restarts | Payload and statistics start empty. Settings saved on the host volume survive. |

For the exact policy, see [eligibility and budget sizing](../orchestrator/maintenance_cache.h),
[the request matcher](../orchestrator/maintenance_cache.cpp),
[the HTTPS responder](../orchestrator/cache_https.cpp), and
[kernel memory sampling and update hooks](../orchestrator/native_update.cpp).

## Repeat the Docker test

Use Docker, Python 3 and OpenSSL. Prepare three distinct compatible native
node release folders as in the
[node Docker walkthrough](https://github.com/FortisNet/node/blob/main/docs/manual-docker-test.md#5-build-sign-and-install-the-node-from-your-checkout).
Choose an interface-2 release for the candidate. The test signs disposable
packages and creates its own test certificate authority.

From the root of `node-os`, build a development image and start the test.
Replace the example paths with your own release folders.

```sh
./image/build-dev-image.sh fortis-node-os:https-cache-lab
python3 tests/https_cache_smoke.py \
  --image fortis-node-os:https-cache-lab \
  --baseline /path/to/baseline/ARCH \
  --candidate /path/to/candidate/ARCH \
  --rollback-candidate /path/to/another-release/ARCH \
  --report build/https-cache/report.json
```

The test gives the Node OS Docker container a 256 MiB memory limit. It
checks the displayed budget, then reads the responder's actual
`memory.max` and verifies that it stayed within half of the sampled
headroom. The test pauses the update controller after the first HTTPS cache hit so
it can check bypasses while the entry is fresh and verify both payload
copies reach zero bytes after expiry. While the responder still owns the
socket, it verifies that TLS 1.2 gets a protocol-version alert and that a
verified TLS 1.3 request reaches the responder. It checks that a configuration
override of 64 caps the responder during an 80-socket burst. It then
restores the default, resumes updates and verifies a rollback
by stopping another candidate after activation. Look for a fresh hit in
both transitions and `"maintenance_tls13_only": true` and `"passed": true`
in the report. The script removes
its disposable containers and volumes. It finishes with a signed update
while the preference is OFF and checks that it produced zero cache hits.
It also checks the container recorded no OOM kills in that run. This
fixture exercises the update and rollback path under a memory cap. It
does not establish production HTTPS throughput.

For a quicker policy test in a Linux build environment, run
`make build/maintenance_cache_test` followed by
`./build/maintenance_cache_test`.

## Run the 1 GiB concurrency test

This test keeps the maintenance cache enabled and the setting at
10,240 connections. It runs a signed update in a disposable Docker
container capped at 1 GiB. Use two distinct compatible native release
folders. The fixture signs them with a temporary key and uses its local
certificate authority.

```sh
python3 tests/https_cache_capacity_smoke.py \
  --image fortis-node-os:https-cache-lab \
  --baseline /path/to/baseline/ARCH \
  --candidate /path/to/candidate/ARCH \
  --report build/cache-capacity/report.json --require-all-hits
```

The fixture waits for a real maintenance HTTPS hit during the update,
then briefly pauses the update controller so the next worker cannot
take the public socket during the measurement. The cache clock keeps
running. A client in the test network starts 1,000 verified HTTPS GETs
together without pacing or retries. It checks the status, cache
headers and public response body for each reply and compares the
observed outcomes with the change in the keeper's counters.

A separate burst opens more TCP connections than the calculated
capacity and withholds TLS to occupy the slots. The fixture checks
that accepted connections peak at the calculated ceiling and that
the sockets do not count as HTTP requests. Deadline probes check
closure after about 750 ms for a silent peer and two seconds for a
peer that starts sending a TLS record and then stops.
The fixture compares the reported
budget with the responder's actual cgroup `memory.max`, checks parent
and responder peak memory and OOM counters, then resumes the update
and compares the published `/node.json` totals with the CLI.

The connection deadlines and three-second freshness window apply during
the test. The JSON report lists client outcomes and the changes in the
server's TLS, header-read and response-write timeout counters. Use
`--require-all-hits` to require 1,000 validated cache hits and zero
deadline closures during the HTTPS burst. Omit the flag to measure
outcomes on a slower host while still asserting the budget, admission
and statistics checks. `all_https_requests_served_from_cache` reports
whether every HTTPS request completed with a validated cache hit.
The 1,000-request burst checks cache behavior at that load. The
separate TCP burst checks the admission ceiling and does not
measure HTTPS throughput at that ceiling.

### Offer 10,000 TCP connections at once

Add `--socket-attempts 10000` to the command above and use a separate
report path, such as `build/cache-capacity/10000-connections.json`.
The 1,000 HTTPS requests still run first. For the admission test,
the driver initiates 10,000 TCP connections without retries and holds
them open without sending TLS. The script checks that all attempts were
submitted inside one 750 ms silent-socket window, that the responder
reached its memory-derived ceiling, and that the burst did not add any
HTTP request counts.

The report separates the client's TCP outcomes from the responder's
peak active connections. A successful TCP handshake can still be
waiting in the kernel's accept queue. Use `socket_burst.peak_connections`
to see how many sockets the responder actually admitted at once.
`cgroups_before_socket_burst` and `cgroups` show the kernel's peak memory
and events before and after the admission test. Peak memory accumulates
for the lifetime of each cgroup, including the earlier HTTPS burst.

### Offer 10,000 HTTPS requests at once

Use `--https-attempts 10000 --https-only --https-client-processes 8`
with the same image and release arguments, and choose a separate report
such as `build/cache-capacity/10000-https-distributed.json`. Leave out
`--require-all-hits` for this measurement. The test verifies every
completed hit, checks the admission and memory bounds, and reports
whether all requests completed. It skips the independent TCP and
stalled-socket probes so the responder cgroup peak reflects the HTTPS
test session. Each request opens a new TLS connection with a two-second
client deadline. The load generator uses a separate cgroup from the
responder.

Read `https_burst.outcomes` for complete replies and client errors.
A client timeout can include time waiting for TCP admission, decryption
or a complete HTTP response. The server's timeout counters track
accepted sockets only. Compare the recorded launch span and client
and responder CPU times when checking whether the generator kept up.
The client and responder timers run independently. The host still
checks the original three-second freshness deadline before serving a
hit, regardless of how long a client waits.
