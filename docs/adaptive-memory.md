# Adaptive memory management · Stage 3.36

Node OS can move infrequently used pages out of ordinary RAM during a
short burst. A page is a small block of memory. ZRAM keeps pages compressed
in RAM and costs CPU time. Encrypted disk swap stores pages on the system
disk and costs I/O time. Both can help a busy machine stay reachable.
Neither guarantees that Linux can satisfy every allocation. Sustained
swapping is a reason to reduce workload or provision more RAM.

## What happens at boot

1. The VM grows its root filesystem. The native controller runs the memory
   policy on each machine boot, including subsequent boots. This is independent
   of whether VPN is enabled. A container must leave host swap alone.
2. It reads the saved choices, CPU allowance, memory and usable disk space.
   A missing configuration selects automatic mode. A malformed one produces
   an error. Startup logs a deferred policy and continues if setup fails.
3. It prefers ZRAM at priority 100 when eligible. Disk swap uses priority 10.
   Linux decides when to move a page. An allocated 1 GiB swap area can be empty.
4. The recorder checks pressure about every five seconds. The gateway uses
   the result to limit new work. It does not resize the swap devices on each
   sample. Reboot or run `fortis memory apply` after changing VM resources.

### How automatic sizing works

**CPU** means the number of logical CPUs the process may use, reduced by
the tightest visible cgroup v2 CPU quota from its own group through the
root. A quota of 150000 per 100000 counts as 1500 millicores. Below
**2000 millicores** automatic ZRAM stays off. Exactly two CPUs qualify.
Shared cloud vCPUs may have variable performance. Affinity and quotas do
not measure CPU steal or guarantee two dedicated physical cores.

**ZRAM** uses the smaller of 2048 MiB and
`floor((whole usable MiB - 1) / 4)`. Skip amounts below 16 MiB. Subtracting
one before division keeps the logical capacity strictly below 25%, even
on an exact multiple of four. For example, 1024 usable MiB yields 255 MiB.
Actual storage grows as pages arrive and includes allocator overhead.
Incompressible data may save little memory. The CPU gate applies independently
of the disk rule, including on larger machines.

**Disk** is automatic only below 4 GiB RAM. Linux reserves some physical
pages, so the controller also checks online memory sections when usable
RAM is between 3584 and 4096 MiB. Very small hosts need at least 256 MiB
usable RAM for the encrypted disk path. The table uses binary units and
**available root filesystem space**, including space already reserved by
this controller. This prevents a repeated apply from counting its own
allocation twice. A provider's advertised disk size can be much larger.

| Space before managed swap | Automatic disk swap below 4 GiB RAM |
| --- | ---: |
| Up to and including 5 GiB | Off |
| Over 5 through 10 GiB | 1 GiB |
| Over 10 through 20 GiB | 2 GiB |
| Over 20 GiB | 4 GiB |

Exactly 10 GiB free still selects 1 GiB. Exactly 20 selects 2 GiB.
A 512 MiB, one-vCPU host with 8.7 GiB free gets encrypted disk swap only.
A two-vCPU host with 938 MiB usable and 13 GiB free gets 234 MiB ZRAM and
2 GiB disk swap. A 4 GiB host can get ZRAM even when disk swap is off.

## Operator guide

Run as root in a Node OS VM. Prefix with `doas` from the administrator account.
These examples are independent choices. Changes apply immediately, can
move live pages, and survive reboot after a successful save.

| Command | Effect |
| --- | --- |
| `fortis memory` or `fortis memory status` | Inspect actual usage, capacity, policy and current counters |
| `fortis memory help` | Show the CLI syntax |
| `fortis memory history` | Print recent samples in CSV format |
| `fortis memory swap disable` | Turn off managed disk swap |
| `fortis memory swap enable` | Use the disk tiers even on larger RAM hosts, with a minimum request of 1 GiB |
| `fortis memory swap size 2G` | Request exactly 2048 MiB |
| `fortis memory swap auto` | Restore automatic disk rules only |
| `fortis memory zram disable` | Turn off compressed swap |
| `fortis memory zram enable` | Explicitly allow automatic sizing even below two CPUs |
| `fortis memory zram size 64M` | Set a fixed size even on a one-vCPU host |
| `fortis memory zram auto` | Restore CPU gating and automatic sizing |
| `fortis memory cpu 1500` | Treat CPU availability as 1.5 CPUs for this policy |
| `fortis memory cpu auto` | Measure CPU allowance again |
| `fortis memory apply` | Recompute using the stored choices |
| `fortis memory auto` | Reset all three choices and recompute |

The CPU override changes the sizing input only. It cannot allocate more
vCPUs. Use it for an allowance that Linux cannot see. Explicit ZRAM settings
take precedence. For example, after setting ZRAM to 64M, setting CPU to
1000 keeps 64M until you also select ZRAM auto.

Sizes are whole MiB with an optional uppercase M, or whole GiB with G.
Allowed fixed sizes are 16 through 16384 MiB. Explicit ZRAM can use up to
half of usable RAM. Disk swap must leave at least 2 GiB free at creation.
This check cannot prevent later unrelated writes filling the volume.

### Change or remove swap safely

1. Inspect status and reduce load before resizing. Check for other active
   swap devices. The controller refuses to change a mixed setup.
2. For devices about to change, the controller adds up pages that might
   have to return to RAM. It requires that much available memory plus the
   larger of 64 MiB and one eighth of usable RAM. For example, returning
   120 MiB on the small VM needs at least 184 MiB available.
3. A refusal leaves the existing policy in place. Let the workload finish
   and retry. Never force removal of a live backing device. The headroom
   check is a point-in-time estimate and concurrent loads can consume it.
4. Changes are serialized. The controller attempts to restore the previous
   device sizes on error. If it reports incomplete rollback, inspect
   `fortis memory status` and `cat /proc/swaps`, reduce load and reapply.
   Use `fortis memory auto` to replace a malformed saved policy.
5. Persistent choices live in `/etc/fortis/memory.conf`. The controller
   writes a private replacement file and renames it. Use the CLI so the
   checks run. Runtime ownership markers and samples live in
   `/run/fortis-memory` and are discarded on reboot.

## Why disk swap uses direct I/O and early reclaim

The controller preallocates an anonymous ext4 file. A direct-I/O loop
device holds it open. Linux device mapper encrypts sectors with
`aes-xts-plain64` before they reach the backing device. Only the mapped
block device at `/dev/fortis-memory` becomes disk swap. A fresh random
key is generated on creation. The controller locks the setup buffer and
clears it after loading the mapping. It stores no key in the settings.
The mapping needs its key while active. This protects disk contents at
rest and does not protect against a privileged live host administrator.
There is no plaintext fallback or hibernation support. A new boot creates
fresh storage. ZRAM uses the kernel's existing `/dev/zram0`.

In early stress runs SSH stalled even with direct I/O alone. Loop, filesystem
and encryption work all need some free memory to make progress. With disk
swap active the controller raises these Linux settings only when necessary.

| Setting | Minimum requested, using usable RAM in MiB |
| --- | --- |
| `vm.min_free_kbytes` | Smaller of 24576 and RAM × 64 |
| `vm.watermark_scale_factor` | 256000 divided by RAM, clamped to 10 through 500 |

On the small test host these became 24576 and 500. The previous values
were 2652 and 10. Disabling disk swap restored both. If an operator has
changed a value since it was set, restoration leaves that edit alone.
Earlier reclamation can increase disk activity. Track latency under the
node's real workload before raising capacity.

## Reading the dashboard and history

Open **Memory protection** on the host overview, or use the CLI. The
overview is a snapshot at page generation. The recorder writes a private
pressure level with a monotonic timestamp and up to 120 CSV rows in
`/run/fortis-memory`. The first sample and roughly one per minute thereafter
give about two hours of recent history. Restarting the recorder starts a
fresh series. The minute samples are snapshots and may miss brief peaks.

| Field | Source and meaning |
| --- | --- |
| Available RAM | Linux MemAvailable estimates pages usable without swapping |
| ZRAM and disk used | Allocated swap slots in /proc/swaps, independent of compression |
| Stored, compressed, allocated | ZRAM mm_stat reports original data, compressed bytes and total allocator footprint |
| RAM saved | Original bytes minus allocator footprint, with a floor of zero |
| Effective compression | Original bytes divided by allocator footprint, undefined when empty |
| Disk read and write | Sectors on the encrypted device converted to KiB. The CLI shows totals and CSV shows rates over the most recent sample interval |
| PSI | Memory pressure stall information, some avg10. A high value means tasks spent time waiting on memory |
| OOM kills | Cumulative Linux oom_kill counter since boot. A new kill raises pressure even if available memory has recovered |
| Time | CSV uses Unix seconds. Pressure freshness uses monotonic seconds, unaffected by wall-clock correction |

Rates are blank on first observation, counter reversal or gaps over 20
seconds. Missing PSI is shown as unknown or blank. Disk I/O excludes ZRAM.
The detailed CSV stays local. The normal gateway capacity report conveys
reduced headroom to the publisher. This change adds no public history feed.

## What VPN users experience

The recorder chooses the most severe matching row. Disk activity is the
combined measured read and write rate expressed over five seconds.

| Level | Trigger, any condition | Temporary client target with 64 slots and one monitor |
| --- | --- | ---: |
| Critical | Under 5% available, PSI at least 20%, or a new OOM kill | 0 |
| High | Under 10% available, PSI at least 5%, or three consecutive busy disk samples | 31 |
| Moderate | Under 20% available, PSI at least 1%, or at least 1024 KiB disk activity | 47 |
| Normal | None of these | 63 |

A busy disk sample meets the moderate disk condition. The gate reduces
new admissions immediately and recovers one level after twelve consecutive
cooler readings, roughly a minute. With 40 connected clients and a high
target of 31, availability becomes zero and nine are over target. The gate
leaves those sessions alone. At moderate pressure the same 40 clients
leave room for seven. This mechanism cannot prevent Linux from killing
processes during extreme memory exhaustion.

The monitor keeps its reservation. The gateway reports the constrained
application budget after dedicated slots. Existing issuer rules still
control paid and free allocations. Automatic increases pause while under
pressure. The operator's configured limit and revision remain untouched.
An operator drain keeps the target at zero throughout recovery.

The gateway reads `/run/fortis-memory/level` on capacity operations, outside
the packet loop. A stale normal reading older than 20 seconds becomes
moderate. More severe stale levels stay in force. Invalid levels and future
timestamps close admissions. If the file cannot be opened, standalone
gateway behavior applies without a memory restriction. Check recorder
health and permissions if the dashboard and capacity report disagree.

## Test and release checklist

The controller and gateway are separate C++23 builds. Package both for
the full behavior. Updating only Node OS gives swap and observation, while
an older gateway ignores the pressure signal. The v0.20.0 VM kernel supplied
ZRAM, loop and dm-crypt in the lab. No new kernel was needed.

1. Run the Node OS observations test with assertions enabled. It includes
   `tests/memory_policy_test.h` for thresholds, overrides, invalid settings,
   repeated pressure and recovery. Run FortisWire's `vpn/tests/capacity.cpp`
   for every target from zero through 256 and the existing drain cases.
2. Boot disposable VM overlays with the candidate controller. Inspect
   `fortis memory auto`, `cat /proc/swaps` and `fortis memory history`.
   Check CPU overrides at 1999 and 2000 with ZRAM in auto. Restore CPU auto.
3. On a 512 MiB guest, set disk to 2G and ZRAM to 64M. Reject an oversized
   request, reboot, verify a changed boot ID and both sizes. Restore auto.
4. On that isolated guest only, with disk swap active, run the opt-in fixture
   below. Compile for the guest architecture on a build host. The fixture
   checks machine markers and size, writes two markers per 4 KiB page,
   holds for twelve seconds and checks the markers after paging. The other
   bytes are zero, so this deliberately exercises compressible data.
   Add the optional `--dense` argument to write and verify every word
   using a repeatable pseudo-random sequence. Dense pages require more
   CPU and disk work. Allow time for paging after the hold ends.

```sh
c++ -std=c++23 -O2 -static tests/memory_pressure_lab.cpp -o memory-pressure-lab
# After copying the binary to the disposable guest
./memory-pressure-lab --disposable-512m-vm
```

5. During the hold check SSH, memory status and VPN status from a second
   session. If the reported headroom is insufficient, verify that disabling
   swap is refused. Expect the fixture to print verified, zero new OOM
   kills and gradual recovery. After load ends, disable swap and compare
   both kernel settings to the original values. Restore automatic policy.
6. Before release repeat on the final signed image, including reboot,
   mixed VPN traffic and a longer workload with incompressible data.
   A short allocation test does not establish sustained throughput.

### Stage 3.36 observations

Local Docker-hosted x86-64 QEMU guests used disposable image overlays.
The controller and gateway were cross-built as static Linux binaries.
These are candidate integration checks, separate from signed release CI.

| Assigned RAM in MiB | vCPUs | Disk GiB | Usable RAM MiB | Automatic ZRAM MiB | Disk swap MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 1 | 10 | 435 | 0 | 1024 |
| 1024 | 2 | 15 | 938 | 234 | 2048 |
| 2048 | 2 | 26 | 1945 | 486 | 4096 |
| 4096 | 2 | 10 | 3893 | 973 | 0 |
| 8192 | 2 | 10 | 7919 | 1979 | 0 |

One temporary 512 MiB London Droplet used a separate candidate controller
with VPN disabled. Earlier prototypes stalled twice and required power
cycles. After direct I/O and earlier reclaim, three 345 MiB runs verified
their markers. Disk usage during the three checks was 198, 61 and 157 MiB.
The middle run explicitly enabled 108 MiB of ZRAM on one CPU. Each unsafe
swap removal was refused. The final OOM count was zero. Both devices were
disabled and kernel settings restored before the test Droplet was removed.

A nested CPU quota check used a 0.95 CPU child inside a 0.75 CPU parent.
The controller measured 750 millicores. With automatic sizing, a manual
1999 input disabled ZRAM and 2000 enabled 108 MiB on the small VM. A fixed
64 MiB request persisted across the CPU change. A previously raised
26540 KiB kernel minimum remained in place after enabling and disabling
disk swap. The 512 MiB reboot test retained a 2 GiB swap and 64 MiB
ZRAM request before returning to automatic mode.

With local fixture enrollment and the candidate gateway, the 512 MiB
VM reported 63 → 0 → 31 → 47 → 63 client places. The configured limit
stayed 64 with one monitor. Manual drain during high pressure produced
zero and resume returned 31. The final sample showed zero OOM kills.
The test exercised capacity reporting with no connected customers.

A separate one-vCPU VM comparison explicitly enabled ZRAM. During the
dense pass the controller reported 6976 KiB saved, versus 80712 KiB
during the following sparse pass. Both verified with zero OOM kills.
These are snapshots of all swapped pages on the guest. The second pass
could include pages from the first. They illustrate sensitivity to the
workload and should not be used to predict a production compression ratio.
