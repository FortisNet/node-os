# FortisNet server performance review · 13 December 2026

**Start with HTTPS connection reuse and the time clients spend waiting for fresh data.** Measure the deployed version before changing capacity. Smaller packages and XZ compression save disk space. The kernel audit established no improvement in request handling or startup time.

This review covers Node OS b77edb7, its pinned Node 0.0.9 (c9fc985), and Node main 8f89187. It uses local source and earlier test results. The live release, resource limits, traffic mix and provider response times were not observed. No production load was generated.

## Where the evidence points

| Measurement | Observation | Interpretation |
|---|---|---|
| Authenticated network catalog, local HTTPS | Warm median 0.149 ms, p95 0.176 ms across 20 successes. Reconnect median 6.165 ms, p95 8.209 ms across 32 successes. | Reuse is worth testing. Warm requests were sequential and reconnects used eight threads. The difference includes concurrency and connection setup. It cannot predict a production speedup. |
| Price route test, ARM64 Docker, RAM-backed storage | 1,700 hot HTTP requests/s offered. All 61,200 hot requests in each phase delivered six fresh quotes. Healthy p99 was 22.44 ms. Stalled-provider phase hot p99 was 12.61 ms. | Cached reads held up in this fixture. The 10,200 figure is quotes/s. Public TLS, the cloud VM and real provider latency were outside the test. |
| Cold price lookups with deliberately stalled providers | 942 of 1,080 returned 503 and 138 returned missing. | This is an overload protection test. Track cold success, freshness and time to first usable quote separately from hot latency. |
| Local update fixture | 4 MiB took 648 ms with one failed read probe. 64 MiB took 1,066 ms with two. | Re-test recovery on representative state sizes. Failed probe counts alone cannot establish outage duration. |

Evidence comes from the [November 29 benchmark](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/build/node-os-streaming-update-gcc.json), [benchmark procedure](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/tests/node_os_benchmark.py) and [price load results](https://github.com/FortisNet/node/blob/8f89187e70d4167d9de26a5945fc09940fb8d5e0/docs/price-performance-audit.md). These runs used different workloads and versions.

## Ranked experiments

### 1. Reduce unnecessary connections

Check requests per connection and the distribution of gaps between requests by client type. Reuse a bounded HTTP client pool for bursts to the same node. Stagger recurring polls and reconnects after restart. For mobile clients, record whether the network actually permits reuse after backgrounding. Keep authentication and deadlines unchanged.

The [image pin](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/image/node-release.conf) selects 0.0.9. That tag uses a fixed 15,000 ms idle interval in src/app/https_listener_internal.h. Node OS allows FORTIS_HTTPS_KEEP_ALIVE_IDLE_SECONDS through [the controller](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/orchestrator/native_update.cpp), but only a supporting Node release can apply it. [Newer HTTPS settings](https://github.com/FortisNet/node/blob/8f89187e70d4167d9de26a5945fc09940fb8d5e0/docs/native-https.md) default to 15 seconds and allow 1–120. Test 45 seconds for observed 30-second polls or 75 seconds for 60-second polls only when slots are available. Start with the existing cap of 256. Longer idle periods can crowd out new clients. Check fresh client success and peak memory alongside reuse.

### 2. Improve the first useful wallet response

Measure time from opening a screen to fresh prices, balances and sync results. Break it down by cache hit, authorization, queue, upstream calls and response transfer. Use the existing snapshot for supported instruments. Check for duplicate misses for the same public quote before adding shared in-flight requests. Respect provider budgets and Retry-After. Avoid synchronized retries. Preserve per-device authorization, quotas and freshness labels. Track provider requests per successful screen and unanswered instruments. Never hide failures by counting stale data as fresh.

### 3. Reduce CPU spent scanning idle sockets if profiling confirms it

[The HTTPS listener](https://github.com/FortisNet/node/blob/8f89187e70d4167d9de26a5945fc09940fb8d5e0/src/app/https_listener.cpp) counts admitted connections in Dispatch and rebuilds and scans a poll array in Run. The 10 ms poll timeout can return early on socket events or worker completion. It is not a fixed delay on every request. Benchmark the same active traffic with increasing idle occupancy. If scan time grows materially, test an admission counter with completion and cancellation checks, followed by a compact active set or epoll. Preserve buffered TLS reads, health checks, handshake fairness, graceful shutdown and descriptor reuse tests. Increasing maximum connections alone can increase scan work.

### 4. Tune the VM against the observed bottleneck

| Signal during slow requests | Next comparison | Evidence of improvement |
|---|---|---|
| CPU steal time or cgroup throttling rises | Same release and traffic on dedicated vCPU or a less contended host. Inspect parent limits first. | Lower p99 and more successful requests per unit cost |
| One busy listener thread with idle CPU elsewhere | Profile handshake and connection scans before increasing route workers | Lower CPU per completed request with stable admission |
| Storage sync delays overlap slow writes | Compare storage tiers using equal datasets and identical durability. Measure queueing and lock hold times. | Faster acknowledged writes with successful restart and recovery |
| Memory pressure or compaction overlaps latency spikes | Compare transparent huge pages in always and madvise modes on a disposable VM | Lower p99 with stable memory and throughput |
| Large remote transfers dominate | Compare the configured CUBIC default with BBR over representative paths, including WireGuard | Better transfer time without worse small-request latency |
| Background jobs overlap API stalls | Run with idle and active sandbox workloads, then test bounded background concurrency or CPU weights | Stable API p99 while jobs still finish on time |

[Kernel defaults](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/image/kernel/config.x86_64) include performance optimisation, 1,000 Hz, dynamic preemption, transparent huge pages set to always and both TCP algorithms. Verify actual runtime settings. Keep timer frequency, guest drivers, mitigations, filesystem durability and sandbox isolation unchanged for the initial comparisons. Test boot time separately from request performance, from power-on through the first successful authenticated request.

### 5. Measure restart and update disruption

Use the same node identity through an update. Probe health, authenticated reads and writes separately. Record last success, first failure, first sustained recovery and time to drain reconnects. Compare backup, stop, selection and readiness intervals. Repeat with state sizes representative of real deployments and verify rollback. Do not reduce signature verification, backup coverage or readiness checks to improve timing.

## How to decide

Use a disposable x86-64 VM matching the target provider, CPU, memory, disk and signed release. Run the client on another host. Test the same build with one variable changed, alternate the run order and repeat at least three times. Warm up for two minutes, then record ten minutes per run. Compare the same offered load, concurrency and request mix for reused versus new connections. Include catalog, prices, wallet sync, writes, provider delays and a restart burst. Record client scheduling delay separately.

Report successful requests/s, p50, p95, p99, timeouts, 429s, 503s, freshness, CPU per success, memory peak and cost. Count unsuccessful requests in the denominator. A proposed acceptance rule is at least 10% lower p95 at the same load or 10% more successful throughput at the same latency budget, beyond run-to-run noise. Reject regressions in p99, availability, freshness, recovery or isolation. These are proposed criteria, not measured gains.
