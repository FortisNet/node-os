# Stage 3.11 · Always-on Linux observations

## Follow one sample

A machine can run a Node without a VPN. Its operator still needs to know whether a slowdown came from CPU, memory, the VM host or a network interface. The standard native supervisor samples the host independently of the gateway. There is no new listening socket, kernel patch, agent login, cloud token or customer tracking database.

```text
Linux procfs  ───────────────────────────┐
optional gateway health and capacity ────┼──► Recorder ──► bounded history ──► operator GET and charts
optional worker class and event counts ──┘         │
                                                   └──► closed five-minute summary
                                                          │
                                         signed VPN registration, if enabled
                                                          │
                                                    VPN directory
                                                          │
                                          private database → delayed public charts
```

1. On standard machines the native supervisor starts a separate child called `fortis-metrics`. It checks the child during supervision and restarts it after exit. The child exits with its parent. Emulated installations and alternate state roots skip this service. The production state root is `/var/lib/fortis/state`. Absolute monotonic deadlines are five seconds apart. Late work skips missed deadlines. For example, 200 ms of sampling leaves about 4.8 seconds until the next tick. Certificate and upgrade work runs separately.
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
| /proc/net/dev | Bytes, packets, drops and errors in both directions | 5,000,000 extra RX bytes in 5 seconds gives 8,000 kbps. Count device-backed leaf interfaces once across NICs. A VLAN and its bond must not add the same packet again. The fallback for fixtures uses Ethernet names. Validate unusual virtual NICs against sysfs. |
| /proc/net/snmp and /proc/net/netstat | Host TCP, UDP and Linux listen counters by field name | A receive buffer error can also count as a UDP input error. Adding them would exaggerate the problem. A retransmit can come from a host service. |
| /run/fortiswire-health.json | Exit checks, tunnels and monitor burst | All four gateway, forwarding, DNS and exit checks must pass for ready. Three missed probes give 100% loss and unknown RTT. Repeated checkedAt values do not create extra bursts. |
| /var/lib/fortis/fortiswire/capacity.v1 | Explicit admission limit and drain state | A limit of 32 on a machine provisioned for 64 is valid. Missing policy is unknown. The OS never writes capacity. |
| /var/lib/fortis/fortiswire/session-counts.v1 | Coordinated worker gauges and event counters | Opened 12 → 15 means three new associations. A worker change reestablishes the baseline. Worker CPU measures one process relative to one core. |

The gateway sources require `/etc/fortis/fortiswire.enabled`. Health becomes unknown at age 20 seconds and worker measurements at 15 seconds. No host-wide Internet probes run on VPN-disabled systems. Monitor RTT describes the synthetic path, never an individual customer's experience. No packet inspection is performed. The host counters cover the Linux stack exposed by these files, including management traffic. They do not attribute TCP failures to a tunnel.

## Persistence and bounded cost

Each file `metrics-STEP-SLOT.json` contains at most 120 closed points. The generation is floor(UTC seconds / (page width × step)). The slot is generation modulo page count. A reader checks the exact generation. A page from a previous trip around the ring cannot appear current. Duplicate or backward writes to the same generation cannot replace a newer point.

| Seconds | Files | Page duration | Full pages before the current page |
|---:|---:|---:|---:|
| 5 | 13 | 10 min | 2 hours |
| 60 | 49 | 1 hour | 48 hours |
| 300 | 217 | 10 hours | 90 days |
| 3600 | 147 | 5 days | 730 days |
| 86400 | 32 | 120 days | 3,720 days |

Minute pages hold 60 points. Other widths are 120. The extra page allows the current generation to fill. The five-second tier lives in `/run/fortis-observations` on volatile storage, read-only at `/observations` inside Node. Check that /run is tmpfs. Reboot drops those pages. Persistent pages live under `deployment/public` in the state root. The directory name reflects the report mount, not access policy. Only the authenticated Node routes may serve these files. Never configure a static file server on either directory.

A sample updates every open bucket before any page write. If a five-second page fails for two hours, still expect minutes and five-minute history. Each write has a separate error boundary. A later sample reports errors. Failure of the entire disk can also prevent the error report from being persisted. Check external collection age independently.

Every minute `deployment/observation-open.v2` saves open persistent accumulators including sums and counts. The next recorder validates shape and time before restoring them. This preserves an 80% peak even when the first reading after restart is 10%. A crash can lose readings since the checkpoint, typically up to a minute, or more during storage failure. Replacement is atomic without forced disk sync. Never infer billable usage from these observations.

## Reading an incident

1. Compare sample count with step divided by five. For 60 successful ticks in five minutes, 15 ready seconds out of 300 known means 5% readiness even when the last status is healthy. If only 15 seconds are known and all are ready, coverage is 5%. These seconds are sampled estimates. Do not label the remaining 285 seconds healthy. Check drain seconds and minimum limit together.
2. Across a 25-second pause on the same boot, an increase from 100 to 5,100 drops contributes 5,000 at the next tick. Rates across the long gap are unknown. A changed boot identity, changed interface set or decreasing counter invalidates the affected baseline. A process restart loses volatile counter baselines. A peak shorter than a tick can escape detection.
3. Inspect CPU and steal in hundredths of one percent. A reading of 40 means 0.40%. Compare softirq with softnet drops and budget exhaustion, TCP timeouts, UDP buffer errors and conntrack use versus maximum. At 98% tracking use, investigate connection churn before adding channels. Memory pressure can exist with free memory. Linux PSI reports the recent fraction of time some work was waiting for CPU, memory or I/O. The x86 VM boot line enables `psi=1`. Check /proc/pressure after boot. Missing kernel support leaves gaps.
4. Compare physical traffic and the separate fwpoint counters. Tunnel totals describe inner bytes and packets, exclude monitor 31 and can reset when membership changes. Do not add them to NIC traffic. Disk time counters measure accumulated work in milliseconds. Multiple operations may overlap. Clock offset measures the local kernel estimate. Neither metric is a client latency measurement.
5. Use burst histograms to detect long tails. Each distinct successful burst contributes one median. The absolute difference between consecutive RTT observations estimates jitter. Lost bursts contribute to loss and have no latency. With 87 independent probes and 1% loss, the probability of observing no loss is about 42%. Use a longer view.

The recorder keeps up to ten minutes of recent observations for local incident files. A ready-to-down transition, three missed probes in one burst, OOM kill, CPU at least 95%, steal at least 15% or tracking at least 95% can trigger a capture. The first copy includes the trigger and the final copy adds about five minutes. Look in root-only `deployment/incidents/event-N.jsonl`. At most one capture starts per hour. The hour modulo 64 chooses the slot, so later events can replace earlier ones. Hourly cleanup expires files older than 30 days. A restart can interrupt post-event collection. These files contain detailed aggregate activity. Keep them private and apply equivalent limits to backups.

## Changing a measurement

[metrics.json](metrics.json) defines the local vector and the smaller signed vector. They use different indices. Append fields, choose bounds and units, then run the following from a workspace with node-os, node and vpn-page side by side.

```sh
python3 -B node-os/tools/observation_schema.py --write
python3 -B node-os/tools/observation_schema.py
```

Review generated C++ fields, registration and Go limits, SQL positions and chart definitions together. Update producer logic, hand-written report queries, older chart mappings and fixtures separately. Regeneration alone cannot detect an incorrectly computed value. Deploy readers before increasing the signed width.

## Failure exercises

- Start with no VPN marker. Authenticate and open `/dashboard/host` and wait for two complete ticks. The first CPU delta is unknown. Memory can already be visible. The VPN page indicates disabled.
- A counter falls from 110 to 3, a NIC list changes or a sample gap exceeds 20 seconds. The affected rate becomes unknown until a new baseline exists. A missing file has no authority to report zero. A true unchanged counter produces zero.
- Remove gateway input in an isolated fixture. Host measurements continue. Stale probes disappear. Missing worker data cannot be converted into a paid or free count.
- During drain, check the drain flag, limit and connected tunnels together. Existing tunnels can outlive a reduction. Spare slots in the app also depend on reservations and the paid reserve.
- If storage fails, check the write error counter, supervisor logs, filesystem space and the report mount. The sampler catches write exceptions separately from worker recovery. Missing points leave gaps. Do not grant the HTTP user write access.
- If the directory shows no summary, compare the UTC clock, age of the run file, signed report size and the preceding five-minute bucket. A timing gap after restart or version skew can leave the field absent.

Run `make unit-tests` in the supported Linux build environment. The observations test covers protocol parsing, counter resets, NIC replacement, CPU and memory arithmetic, stale input, worker changes, repeated readings, all five ring durations and closed summary publication. For offline replay, pass a temporary fixture directory to the built `observations_test`. Its `ticks` file contains one pair of Unix seconds and monotonic milliseconds per line. Each seconds-named child contains procfs-shaped inputs and optional gateway files. The test writes pages into that temporary directory. Use sanitized counters only.
