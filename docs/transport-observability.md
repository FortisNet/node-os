# Private transport observations

Stage 3.21 adds two local commands implemented in C++23. They require an updated gateway writer and an updated Node OS recorder. Neither is installed by this document. The installed driver, public dashboard, signed directory and public API need no changes. The feature has no effect on admission, session expiry or channel limits.

## Quick start on an updated test host

```sh
doas fortis vpn transport
doas fortis vpn transport history
```

The first command prints the newest completed interval if its end is at most 90 seconds old. History prints up to 60 UTC minute slots in chronological order. Wait for a fresh baseline and a full minute after startup. Missing slots are gaps. A quiet, healthy writer produces real zeros. A missing writer produces “No fresh transport samples available.”

## From a packet to a row

1. The gateway dispatcher accumulates unsigned counters in memory on its own thread. It adds no labels for customers or devices. The existing worker reports a snapshot to the parent. This design assumes one reporting worker for the pool. Independent workers must be aggregated separately before any future multi-worker rollout.
2. The parent publishes a separate transport-counts.v1 next to session-counts.v1. It writes a private temporary file and renames it. The old session file retains its format. No network client needs access to either file.
3. The host recorder checks the optional snapshot on its normal five-second tick while VPN recording is enabled. It rejects future snapshots, ages of 15 seconds or more, invalid gauges and invalid field counts. It subtracts the previous baseline after 60 to 75 elapsed seconds. Duplicate reads cannot repeat a completed interval. A changed process ID, clock reversal, counter rollback or excessive gap forces a fresh baseline. A missing read alone does not invalidate an otherwise measurable interval.
4. Each completed difference goes into /run/fortis-transport/transport-N.txt with mode 0600. N is the ending UTC minute modulo 60. The reader checks the embedded time before showing a slot. Files are volatile. Restarting the recorder loses the open interval. Rebooting clears the history on systems with volatile /run. Disabling recording clears the baseline and previously written rows age out.
5. The root-only CLI reads these files locally. No per-packet logs, addresses, credentials, certificates, device identifiers or destination labels are retained in the rows.

## Input contract

The text snapshot has exactly 28 whitespace-separated decimal integers. The first three are Unix seconds, positive worker PID and minimum remaining transmit records across current associations at sampling time. This last gauge is -1 if none are present. It is neither a time average nor the lowest point over the minute. The following 25 cumulative counters use zero-based indices.

| Indices | Fields in order |
| --- | --- |
| 0–5 | Delivered writes, delivered reads, dropped writes, rejected reads, transmitted plaintext bytes, received plaintext bytes |
| 6–7 | Duplicate and stale filter hits before authentication |
| 8–12 | Accepted late records at depths 1–7, 8–63, 64–511, 512–4095, 4096 or more |
| 13 | Successful kernel bindings |
| 14–16 | Candidate processing CPU microseconds, candidates, handshake failures |
| 17–23 | Successful replacements taking at most 10, 50, 100, 250, 500, 1000 ms, then over 1000 ms. Each event increments exactly one bin |
| 24 | Sum of observed replacement times in whole milliseconds |

Keep the writer in FortisWire vpn/include/transport_metrics.hpp and the parser in orchestrator/transport_observation.h synchronized. Change the filename version if changing field order.

## Reading a row

- utc is the end time. seconds is the measured interval. tx_records_s and rx_records_s use integer division. Byte counts are interval totals at the transport boundary and can include control traffic. For example, 75,000,000 tx_bytes over 60 seconds gives 10 Mbps of recorded payload. Do not equate it with physical interface bandwidth or subscriber data.
- tx_drops and rx_rejects describe local outcomes. They cannot measure end-to-end loss. Filter hits are preliminary classifications of incoming sequence numbers. They do not prove an attack. Once this worker has bound a kernel session, kernel_seen is 1 and duplicate, too_old and all reorder_bins values are -1 because the kernel reports only a generic failure. A full minute without new binds does not restore visibility.
- candidates includes new associations. handshake_failures counts the dispatcher failure path. replacements counts promotions with an incumbent, excluding the monitor slot. Candidates and promotions can land in different minutes. candidate_cpu_us measures process CPU during candidate processing, including any concurrent work in that process. It cannot isolate cryptographic cost.
- replacement_total_ms divided by replacements gives the mean when the count is positive. The bins measure elapsed time from observing a candidate to promotion. They cannot establish how long an app waited or whether the user lost connectivity. The p50, p95 and p99 values are bucket upper bounds. A result of -1 means no observation and -2 indicates the open-ended bin above 1000 ms. Combine bins before computing fleet percentiles. Never average percentiles.
- Example with 19 promotions at 8 ms and one at 80 ms gives p95_upper_ms=10 and p99_upper_ms=100. With one promotion, all three ranks describe the same event.

## Troubleshooting

Check VPN enablement, writer version, timestamp freshness and worker stability before interpreting missing rows. A bad sample must never change the VPN policy. Compare low remaining budget with replacements and host CPU, queue drops and scheduling pressure over the same UTC intervals. Use a client-side continuity test to confirm actual interruption. Keep these detailed signals private even on a host with a public dashboard.

The C++ tests in tests/observations_test.cpp cover parsing and the recorder path. The release gate still includes a real coordinated gateway producer feeding a freshly booted Node OS consumer under load, disabled recording, restart, disk errors and operator permissions. Rollback can remove the consumer or producer independently. Missing data leaves ordinary host history available.
