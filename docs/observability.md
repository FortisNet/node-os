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

Both London hosts moved to the native gateway on 29 December 2026. It mounts the registry at the stock path, so they need no marker. A London host that still runs the worker inside a chroot does. On such a host only, verify the active worker root is /opt/fw-london and provision an empty root-owned regular file at `/etc/fortis/observations-london.enabled` before starting the recorder. This selects /opt/fw-london/var/lib/fortis/fortiswire for capacity and session files. Health stays in the host /run. A missing file is unknown. Remove the marker and restart the recorder when returning to stock layout. Never copy the worker registry into the dashboard mount.

The gateway sources require `/etc/fortis/fortiswire.enabled`. Health becomes unknown at age 20 seconds and worker measurements at 15 seconds. No host-wide Internet probes run on VPN-disabled systems. Monitor RTT describes the synthetic path, never an individual customer's experience. No packet inspection is performed. The host counters cover the Linux stack exposed by these files, including management traffic. They do not attribute TCP failures to a tunnel.

## Persistence and bounded cost

Each file `metrics-STEP-SLOT.json` contains at most 120 closed points. The generation is floor(UTC seconds / (page width × step)). The slot is generation modulo the filename modulus. A reader checks the exact generation. A page from a previous trip around the ring cannot appear current. Duplicate or backward writes cannot replace a newer point, even if the clock moves back a whole ring.

| Interval | Filename modulus | Maximum populated pages | Page duration | Local history |
|---|---:|---:|---|---|
| 5 seconds | 13 | 13 | 10 minutes | 2 hours plus partial page |
| 1 minute | 49 | 49 | 1 hour | 48 hours plus partial page |
| 5 minutes | 217 | 73 | 10 hours | Up to 30 days |
| 1 hour | 147 | 7 | 5 days | Up to 30 days |
| 1 day | 32 | 2 | 120 days | Up to 30 days |

The larger filename moduli avoid renaming current files during upgrades. A separate limit counts actual populated pages. A five-minute ring contains up to 8,640 complete intervals in 30 days. Those rows span 72 whole pages or portions of 73 pages when the cutoff falls inside a page. The recorder removes expired rows on the oldest page when the tier advances. Empty pages are deleted. Startup, UTC day changes, backwards clock steps and gaps over five minutes also trigger a sweep. The operator API independently checks row timestamps on every read, including when the recorder is stopped. Physical removal can lag by one tier interval, longer while stopped or if disk operations fail. Expiry uses interval start, so a bucket straddling the cutoff drops as a unit.

## Storage audit and upgrade

[Retention rules](../orchestrator/observation_retention.h) reserve **49,088,512 logical bytes** against a per-node limit of 50,000,000. Normal retention reserves 44,564,480 bytes. Another 15 pages of 256 KiB and 289 files of 2 KiB cover a temporary expiry hold and an isolated replacement. Normal retention covers 95 pages of 256 KiB, 49 pages of 128 KiB, 32 captures of 384 KiB, one 384 KiB replacement and 256 KiB for the checkpoint and current reports. Only one recorder writes at a time. The upper bound includes volatile pages. Filesystem blocks, journal, backups, process heap and separately operated central SQLite storage have different costs. This is a bound on valid recorder files after successful cleanup, not a filesystem quota. An existing installation can begin above budget. Inspect write errors, free space and leftover files after migration. The recorder never removes unrelated files to make room.

### Stage 3.14 continuity

The recorder makes two decisions. Can it assign a reliable timestamp to this reading? Can it safely remove history? A recording can continue during a time service outage when enough evidence exists to answer yes to the first question.

| Condition | Recording and signed summaries | Cleanup |
|---|---|---|
| Normal synchronized time | Normal UTC pages | Enabled |
| Time service lost but wall time still matches this boot’s trusted elapsed clock | Continue normal sampling, report holdover | Suspend long-term expiry and incident churn |
| Startup without a trusted reference or an unexplained large change | Isolated host samples only | No ordinary history writes |
| Time corrected and stable | Resume after the stability check | Wait until the protection interval ends |

**Example 1 — Network interruption.** The kernel was synchronized at 09:00. At 21:00, wall time and elapsed time still agree. The test records 144 five-minute rows across those twelve hours, including a recorder restart, and refreshes the signed input. Registration can still fail if the network itself is unavailable. This feature preserves evidence locally. It does not backfill every missed directory check.

**Example 2 — Incorrect clock.** UTC jumps forty days while only five seconds pass. Comparing each pair of ticks alone would accept consistently wrong time later. Instead the recorder retains the last synchronized mapping and tests against that reference. Boot identity and elapsed milliseconds are private. While the disagreement exceeds 300 seconds the original files and checkpoint remain intact. The recorder writes host-only arrays to `uncertain-N.json` in the volatile mount. Their first value is elapsed seconds rounded to five minutes. Only 288 slots exist, each capped at 2 KiB. They are never signed, appended to a public page or relabeled as UTC. The ring rotates after a day and disappears on reboot. Correct the underlying time source and allow ten minutes after the step back. History expiry remains suspended for 24 elapsed hours following the disturbance.

**Example 3 — Reboot.** After a six-minute shutdown, a synchronized kernel can start recording immediately. The first signed input arrives after a bucket closes. A different boot invalidates cumulative baselines. A backward discrepancy over five minutes or an advance exceeding a day without a comparable elapsed reference requires a full day of stability before normal processing. A consistently wrong synchronized clock across a real reboot cannot be distinguished perfectly from a long shutdown without independent evidence. Verify time against another source before a long-offline host returns. Never force expiry by changing the system clock.

**Storage during a hold.** High-frequency rings still rotate normally in holdover. Long-term rotation cannot overwrite a different generation while protected. An additional 12 five-minute, two hourly and one daily page are available. If that allowance fills, each tier keeps its latest pending close. An older pending close can be displaced. The discard count exposes this loss. Time-based expiry can be physically deferred beyond 30 days during protection. The authenticated reader still enforces its UTC cutoff. Recovery triggers a sweep. A damaged row with a malformed timestamp, value or field count is excluded individually. A structurally unreadable header or oversized file cannot be salvaged by this parser. A syntactically valid wrong number cannot be detected without independent integrity evidence.

**Example 4 — Midnight disk error.** The 00:00 closes fail. The private checkpoint holds the pending persistent rows, last completed summary, recovery counters, current sums, clock reference and bounded same-boot counter baselines. The next process retries before replacing a pending close. A repeated write is idempotent. At the same second or three seconds earlier than a saved tick, the recorder waits for a new five-second slot before adding another sample. New generations and checkpoints with pending persistent rows use file and directory sync. If the entire filesystem is unwritable the checkpoint itself can fail. Data held only in memory cannot survive process exit.

**Operator checks.** View Recorder health privately. Confirm that errors stop rising, pending falls to zero and successful retries increase. Check for discarded rows. A paused expiry flag can outlast a healthy recording stream. For suspended sampling inspect the isolated count and time service before interpreting blank charts. Verify the reporter and protected API separately. Never expose the runtime directory directly through a web server.

Before activation, back up older local history privately if needed. Upgrade the protected API first. The first recorder sweep expires historical rows beyond 30 days, trims old incident files and removes stale recorder temporary files with a numeric PID suffix. Downgrading cannot restore discarded data. The previous slot layout remains readable. The central reporting database keeps its existing separate retention policy.

Run the Linux observations test normally, then run it with `--budget` and `--rollover`. The first benchmark simulates five-second sampling for one day on sparse host inputs. About 42 MB of logical writes describes cumulative write traffic, excluding incident captures, mature boundary trimming and filesystem overhead. The second advances one tick per five-minute close over 366 days with injected empty files and a restart, then closes 7,681 daily intervals separately. It checks exactly 8,640 retained five-minute rows. This sparse exercise does not measure a fully loaded machine. On a canary compare apparent file sizes, allocated blocks and device writes separately. Monitor at least one full day after the oldest page begins expiring.

Minute pages hold 60 points. Other widths are 120. The extra page allows the current generation to fill. The five-second tier lives in `/run/fortis-observations` on volatile storage, read-only at `/observations` inside Node. Check that /run is tmpfs. Reboot drops those pages. Persistent pages live under `deployment/public` in the state root. The directory name reflects the report mount, not access policy. Only the authenticated Node routes may serve these files. Never configure a static file server on either directory.

A sample updates every open bucket before any page write. If a five-second page fails for two hours, still expect minutes and five-minute history. Each write has a separate error boundary. A later sample reports errors. Failure of the entire disk can also prevent the error report from being persisted. Check external collection age independently.

At the last scheduled tick before a minute boundary and again after the close, `deployment/observation-open.v2` saves open persistent accumulators including sums and counts. The next recorder validates shape and time before restoring them. This preserves an 80% peak even when the first reading after restart is 10%. A crash can lose readings since the checkpoint, typically up to a minute, or more during storage failure. Ordinary replacements are atomic. A checkpoint with outstanding persistent writes also forces synchronization. Never infer billable usage from these observations.

## Reading an incident

1. Compare sample count with step divided by five. For 60 successful ticks in five minutes, 15 ready seconds out of 300 known means 5% readiness even when the last status is healthy. If only 15 seconds are known and all are ready, coverage is 5%. These seconds are sampled estimates. Do not label the remaining 285 seconds healthy. Check drain seconds and minimum limit together.
2. Across a 25-second pause on the same boot, an increase from 100 to 5,100 drops contributes 5,000 at the next tick. Rates across the long gap are unknown. A changed boot identity, changed interface set or decreasing counter invalidates the affected baseline. Same-boot restart restores bounded saved counter baselines when present. Missing baselines produce unknown deltas. A peak shorter than a tick can escape detection.
3. Inspect CPU and steal in hundredths of one percent. A reading of 40 means 0.40%. Compare softirq with softnet drops and budget exhaustion, TCP timeouts, UDP buffer errors and conntrack use versus maximum. At 98% tracking use, investigate connection churn before adding channels. Memory pressure can exist with free memory. Linux PSI reports the recent fraction of time some work was waiting for CPU, memory or I/O. The x86 VM boot line enables `psi=1`. Check /proc/pressure after boot. Missing kernel support leaves gaps.
4. Compare physical traffic and the separate fwpoint counters. Tunnel totals describe inner bytes and packets, exclude monitor 31 and can reset when membership changes. Do not add them to NIC traffic. Disk time counters measure accumulated work in milliseconds. Multiple operations may overlap. Clock offset measures the local kernel estimate. Neither metric is a client latency measurement.
5. Use burst histograms to detect long tails. Each distinct successful burst contributes one median. The absolute difference between consecutive RTT observations estimates jitter. Lost bursts contribute to loss and have no latency. With 87 independent probes and 1% loss, the probability of observing no loss is about 42%. Use a longer view.

The recorder keeps up to ten minutes of recent observations for local incident files. A ready-to-down transition, three missed probes in one burst, OOM kill, CPU at least 95%, steal at least 15% or tracking at least 95% can trigger a capture. The first copy includes the trigger and the final copy adds about five minutes. Look in root-only `deployment/incidents/event-N.jsonl`. At most one capture starts per hour. The trigger UTC second supplies N. Keep the latest 32 captures or 30 days, whichever is reached first. This preserves irregularly spaced events without collisions. For legacy slots 0 through 63, modification time provides an approximate trigger date. Hourly cleanup and new captures enforce expiry. Each capture is bounded at 384 KiB. A restart can interrupt post-event collection. These files contain detailed aggregate activity. Keep them private and apply equivalent limits to backups.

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
