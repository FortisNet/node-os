# FortisNet resource efficiency · 13 December 2026

The goal is fewer CPU seconds, less resident memory, fewer physical writes and fewer network bytes for the same successful work. Start with recurring work on an idle VM. Measure busy periods separately so a lower resource graph cannot hide slower responses or rejected requests.

This is a source review of Node OS b77edb7 and Node main 8f89187. The image pins Node 0.0.9. Confirm the running release before applying findings from main. No live utilisation was measured. All figures below are calculated examples or documented budgets.

## First three experiments

| Change | What the code does today | What to verify |
|---|---|---|
| Reuse the supervisor's validated mount setting for the current sleep interval | [Configure](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/orchestrator/native_update.cpp#L398) reads and parses the private configuration. The [supervision loop](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/orchestrator/native_update.cpp#L3942) calls it again after the tick to choose a one- or five-second pause. | Save the interval before moving settings into the controller. Keep normal validation on every tick, an explicit delay after errors and fresh reads on startup. Test a mid-tick change, invalid config, crash recovery and shutdown. |
| Let idle HTTPS wait for work | [The reactor](https://github.com/FortisNet/node/blob/8f89187e70d4167d9de26a5945fc09940fb8d5e0/src/app/https_listener.cpp#L660) rebuilds its poll array, scans slots and waits up to 10 ms when no buffered input exists. | First measure timeout returns and CPU time. Trial a longer wait only with no active sockets and explicit wakeups for shutdown, listener handover, certificate reload and completions. Preserve immediate processing of buffered data and all handshake and request deadlines. |
| Allocate traffic history in smaller pieces | [ServiceTraffic](https://github.com/FortisNet/node/blob/8f89187e70d4167d9de26a5945fc09940fb8d5e0/src/operations/service_traffic.h#L12) allocates 96,768 bytes on the first request to each route, then retains that ring until exit. | Prototype lazy time blocks within the existing 72-hour window. Reclaim expired blocks, preserve empty buckets and route IDs, and benchmark contention, allocator overhead and memory after bursts. |

At one tick every five seconds, eliminating one redundant parse could avoid roughly 17,280 reads and validations per day. At one second the figure is 86,400. Work inside the tick reduces these counts. Reads may be served from memory. This is a small code cleanup with unknown CPU benefit.

A 10 ms idle timeout allows roughly 100 timeout returns per second. A 100 ms empty-listener trial would allow roughly 10. This is a comparison of timer frequency. CPU savings need measurement.

## RAM and concurrency

| Resource | Scale | Recommendation |
|---|---|---|
| HTTPS sessions | About 60 KiB per in-use connection by the [Node budget](https://github.com/FortisNet/node/blob/8f89187e70d4167d9de26a5945fc09940fb8d5e0/docs/resource-budgets.md). 256 occupied sessions imply about 15 MiB before extra buffers. | Keep the existing ceiling initially. Measure reuse, simultaneous idle sessions and kernel socket memory. Avoid extending every client's idle lifetime. |
| Traffic history | 100 touched routes use about 9.23 MiB of ring storage. If 60 have no retained events, freeing those rings would release about 5.54 MiB to the allocator. | Count active routes and occupied time slots before redesign. Verify actual process memory after release. |
| AI processing | One to four workers, each with up to 64 MiB of on-demand working memory. | On an AI-enabled small node, compare one versus two workers. A lower limit reduces worst-case simultaneous demand but can increase wait time. |
| Sandboxes | [Sandbox guidance](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/docs/sandbox.md) estimates 25–30 MiB of runtime overhead per gVisor job. | Check peak memory, CPU usage, job lifetime and idle time. Reclaim finished jobs promptly. Preserve active application leases and isolation. |
| Maintenance cache | [Current implementation](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/docs/maintenance-cache.md) uses one response slot capped at 64 KiB under a 100 MB policy ceiling. | Keep the cache. Turning it off cannot recover 100 MB of idle RAM. Measure the temporary HTTPS responder during updates separately. |

Do not add these examples together. They describe different workloads and some allocations occur only during active requests.

## Network and storage

- Measure inbound requests and outbound provider calls per completed wallet refresh. Combine duplicate requests for the same public data within the existing freshness window. Respect user-specific authorization and quotas. [Some refreshes are already shared](https://github.com/FortisNet/node/blob/8f89187e70d4167d9de26a5945fc09940fb8d5e0/docs/caching.md), so count residual duplicates before implementing another cache.
- Reuse connections for closely spaced requests and stagger recurring refreshes. The [performance review](server-performance.md) describes the version-specific idle timeout. A longer timeout may save handshake CPU while consuming RAM and connection slots. Compare both at once.
- Measure physical writes per successful durable operation, log volume, database growth and compaction. Trace frequent status-file writes to their backing filesystem before counting them as disk I/O. Coalesce unchanged diagnostic output only where heartbeat semantics permit. Keep durable acknowledgements, syncs, backups and recovery checks.
- Track bytes downloaded, installed footprint and boot time separately. The [kernel compression trial](kernel-audit.md) saved 6.88 MB of compressed payload. It established no steady-state RAM or CPU saving.

## Test before changing host size

Use matched disposable VMs and one client host. Compare the same signed release and dataset across a 30-minute idle window, a representative wallet and pricing load, an active sandbox, and a burst followed by 30 minutes idle. Capture an update separately. Repeat three times and change one variable per run.

Start with [the resource dashboard](https://github.com/FortisNet/node/blob/8f89187e70d4167d9de26a5945fc09940fb8d5e0/docs/node-dashboard.md). Record cgroup CPU seconds, throttling, memory.current, anonymous memory, file cache, socket memory, peak RAM, disk write bytes, provider calls and network bytes. Separate Node, supervisor and sandbox costs. Report idle CPU seconds per hour and busy CPU seconds per 1,000 successful requests. Compare latency percentiles, errors, freshness, recovery and job completion alongside resource use.

Prefer a change only when savings exceed normal variation and service quality holds. Consider a smaller VM after measuring peak usage during updates and simultaneous jobs. Leave headroom for reconnects, recovery and workload growth.
