# Stage 3.10 · Always-on Linux observations

## Follow one sample

A machine can run a Node without a VPN. Its operator still needs to know whether a slowdown came from CPU, memory, the VM host or a network interface. The standard native supervisor samples the host independently of the gateway. There is no new listening socket, kernel patch, agent login, cloud token or customer tracking database.

```text
Linux procfs  ───────────────────────────┐
optional gateway health and capacity ────┼──► Recorder ──► bounded history ──► Node GET and charts
optional worker class and event counts ──┘         │
                                                   └──► closed five-minute summary
                                                          │
                                         signed VPN registration, if enabled
                                                          │
                                                    VPN directory
                                                          │
                                          statistics collector → public charts
```

1. The native supervisor calls Recorder during its regular loop. It skips emulated installations and nonstandard state roots. On production images the state root is `/var/lib/fortis/state`. The existing `deployment/public` directory must exist. A steady-clock guard prevents closely spaced controller ticks from oversampling. Expect roughly one reading every five seconds. Slow ticks can reduce coverage.
2. [observations.h](../orchestrator/observations.h) reads cumulative counters and instantaneous measurements. A cumulative counter tells how much happened since boot. Subtract two readings to learn how much happened between them. Calculate rates from actual elapsed milliseconds. A timestamp is UTC Unix time in seconds. The wall clock labels the bucket, while the steady clock measures elapsed time.
3. [observation_store.h](../orchestrator/observation_store.h) reduces **original** readings into five independent tiers. Long-term values do not average pre-rounded minutes. A point closes on the next tick in a later bucket. For example, at 10:05:03 the 10:00–10:05 summary becomes eligible for export. The data from 10:05:03 belongs to the next bucket. An event delta is attributed to the tick that observed it.
4. Each update replaces a page atomically. The Node worker receives the existing read-only report mount. It never needs procfs access to the host or access to the private gateway registry. The dashboard can disappear during an upgrade without deleting the history.
5. The signed registration agent can read a small numeric summary from `/run/fortis-observation`. A disabled VPN produces host history but sends no new VPN registrations. The website never needs to SSH into a node.

## Data sources and interpretation

| Source | Meaning | Example |
|---|---|---|
| /proc/stat | Host CPU busy, steal, wait, busiest logical CPU, context switches and runnable tasks | Busy 20% and steal 15% means the VM lost 15% of accounted ticks to the hypervisor. Check another host before increasing capacity. |
| /proc/meminfo | Total, available, used percentage and used swap | 1 GiB available on a 4 GiB machine means 75% used. Reclaimable cache can contribute to available memory. |
| /proc/vmstat | OOM kills | A delta of 1 warrants checking kernel and service logs even if RAM recovered. |
| /proc/net/dev | Bytes, packets, drops and errors in both directions | 5,000,000 extra RX bytes in 5 seconds gives 8,000 kbps. Ethernet names beginning eth, en and bond are included. Bridges and tunnel interfaces are excluded. Check for double counting on bonded or VLAN hosts and missing custom NIC names. |
| /proc/net/snmp and /proc/net/netstat | Host TCP, UDP and Linux listen counters by field name | A receive buffer error can also count as a UDP input error. Adding them would exaggerate the problem. A retransmit can come from a host service. |
| /run/fortiswire-health.json | Exit checks, tunnels and monitor burst | All four gateway, forwarding, DNS and exit checks must pass for ready. Three missed probes give 100% loss and unknown RTT. Repeated checkedAt values do not create extra bursts. |
| /var/lib/fortis/fortiswire/capacity.v1 | Explicit admission limit and drain state | A limit of 32 on a machine provisioned for 64 is valid. Missing policy is unknown. The OS never writes capacity. |
| /var/lib/fortis/fortiswire/session-counts.v1 | Coordinated worker gauges and event counters | Opened 12 → 15 means three new associations. A worker change reestablishes the baseline. Worker CPU measures one process relative to one core. |

The gateway sources require `/etc/fortis/fortiswire.enabled`. Health becomes unknown at age 20 seconds and worker measurements at 15 seconds. No host-wide Internet probes run on VPN-disabled systems. Monitor RTT describes the synthetic path, never an individual customer's experience. No packet inspection is performed. The host counters cover the Linux stack exposed by these files, including management traffic. They do not attribute TCP failures to a tunnel.

## Persistence and bounded cost

Each file `metrics-STEP-SLOT.json` contains at most 120 closed points. The generation is floor(UTC seconds / (120 × step)). The slot is generation modulo page count. A reader checks the exact generation. A page from a previous trip around the ring cannot appear current. Duplicate or backward writes to the same generation cannot replace a newer point.

| Seconds | Files | Page duration | Full pages before the current page |
|---:|---:|---:|---:|
| 5 | 13 | 10 min | 2 hours |
| 60 | 25 | 2 hours | 48 hours |
| 300 | 217 | 10 hours | 90 days |
| 3600 | 147 | 5 days | 730 days |
| 86400 | 366 | 120 days | 43,800 days |

There are 768 possible pages. A 128 KiB read budget per page corresponds to 96 MiB of page contents at that size. Actual occupancy depends on digit lengths, uptime and missing measurements. Replacing a growing page every five seconds causes more disk writes than the retained size suggests. Check disk latency and write volume on small machines. Atomic replacement avoids torn reads. The telemetry path skips forced disk sync. A power loss can lose recent changes. Closed pages survive ordinary supervisor restarts. Partial buckets and in-memory baselines are lost, including the open daily bucket. The next partial interval carries its actual sample count. This is operational history, unsuitable for billing.

## Failure exercises

- Start with no VPN marker. Open `/dashboard/host` and wait for two complete ticks. The first CPU delta is unknown. Memory can already be visible. The VPN page indicates disabled.
- A counter falls from 110 to 3, a NIC list changes or a sample gap exceeds 20 seconds. The affected rate becomes unknown until a new baseline exists. A missing file has no authority to report zero. A true unchanged counter produces zero.
- Remove gateway input in an isolated fixture. Host measurements continue. Stale probes disappear. Missing worker data cannot be converted into a paid or free count.
- During drain, check the drain flag, limit and connected tunnels together. Existing tunnels can outlive a reduction. Spare slots in the app also depend on reservations and the paid reserve.
- If storage fails, check supervisor logs for `Host observations unavailable`, filesystem space and the report mount. The sampler catches write exceptions separately from worker recovery. Missing points leave gaps. Do not grant the HTTP user write access.
- If the directory shows no summary, compare the UTC clock, age of the run file, signed report size and the preceding five-minute bucket. A timing gap after restart or version skew can leave the field absent.

Run `make unit-tests` in the supported Linux build environment. The observations test covers protocol parsing, counter resets, NIC replacement, CPU and memory arithmetic, stale input, worker changes, repeated readings, all five ring durations and closed summary publication. For offline replay, pass a temporary fixture directory to the built `observations_test`. Its `ticks` file contains one pair of Unix seconds and monotonic milliseconds per line. Each seconds-named child contains procfs-shaped inputs and optional gateway files. The test writes pages into that temporary directory. Use sanitized counters only.
