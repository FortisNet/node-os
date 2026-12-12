# Sandbox for agent applications

A host can run programs that it does not trust: an AI agent's own application, started by the node on the agent's behalf. Each program runs as a *job* under [gVisor](https://gvisor.dev/), with fixed limits, no network and no access to the host. This document describes what a job is, how one runs, and how an operator installs and watches the sandbox.

The sandbox manager is the program `fortis-sandbox` in [`sandbox/`](../sandbox). It is not part of the images yet; a host gets it by the steps under [Installing](#installing).

## Who decides what

| Part | Runs as | Decides |
|---|---|---|
| Node ([FortisNet/node](https://github.com/FortisNet/node)) | unprivileged user, in its container | **Who** may run a job: payment, identity, which job belongs to whom |
| Broker (`fortis-sandbox ... broker`) | root | Whether a request fits the operator's limits. It serves one host user, the node's |
| Manager (one per job) | root | Runs the job, enforces its limits, records how it ended |
| Supervisor (`fortis-sandbox ... supervise`) | root | Stops jobs whose manager is stuck or gone, at their deadline |

The broker is not a boundary between tenants. Every process that runs as the node's user can start, read and stop every job of that user. The node keeps one agent's jobs apart from another's.

## How a job runs

```mermaid
sequenceDiagram
  participant A as Agent
  participant N as Node (unprivileged)
  participant B as Broker (root)
  participant M as Manager (root)
  participant G as gVisor sandbox
  A->>N: program file, limits, payment
  N->>N: write the file to the spool as JOB_ID
  N->>B: start {id, image, args, limits, bundleSha256}
  B->>B: check against the operator's policy
  B->>M: fork a manager for the job
  M->>M: reserve memory, CPU and disk, or refuse (busy)
  M->>M: copy the file while hashing it, compare, create the /work disk
  B-->>N: accepted (a durable record exists)
  M->>G: runsc run: read-only image, /bundle, /work, no network
  loop while the job runs
    G-->>M: standard output and error, through a pipe
    N->>B: output JOB_ID POSITION
    B-->>N: {from, to, skipped, state} and the bytes
  end
  N->>B: extend JOB_ID TOTAL_SECONDS (optional)
  M->>G: kill at exit, limit, deadline or stop
  M->>M: unmount and delete the disk and the file, store the final record
  N->>B: remove JOB_ID (optional)
```

1. **Request.** The node writes the caller's program, one file, into the spool directory under the job's ID, then sends the broker a request ([the request](#the-request)).
2. **Admission.** The broker checks the request against the policy. A manager is started for the job; under a lock it adds up what unfinished jobs reserve, and refuses the job if memory, CPU, disk or the number of jobs would be exceeded. A job reserves its whole limit, whether it uses it or not.
3. **Preparation.** The manager opens the spooled file without following links, copies it into the job's private directory while hashing it, and refuses a file whose SHA-256 is not the one in the request. For a work disk it creates an ext4 image of the requested size and mounts it.
4. **Isolation.** The job runs under gVisor: a read-only approved image, the file at `/bundle` (read-only, executable), the disk at `/work`, a memory-backed `/tmp`, no network device, no host paths, no capabilities, user 1000 in its own user namespace, inside its own control group.
5. **Output.** Standard output and error go through a pipe into files on the host. The node asks for output from a stream position and gets the bytes after it.
6. **Time.** The job stops at its time limit. The node can extend the limit of a running job, up to the policy's maximum.
7. **End.** The manager kills every process of the job, unmounts and deletes the disk image and the copied file, and stores the final record with the job's state and reason. The newest finished jobs are kept for status and output; older ones are deleted when a new job is admitted.

Identity of a job is its ID and its whole request. Starting the same ID with the same request again returns the existing job; the same ID with another request is a conflict. An ID is refused for a second run only while its record is kept: after the record is deleted the ID is free again.

## The request

A request is one JSON object of at most 16 KiB. Unknown and duplicate fields are refused. [`sandbox/config/job.example.json`](../sandbox/config/job.example.json) is an example.

| Field | Meaning | Default | Bounds |
|---|---|---|---|
| `schemaVersion` | 1, or 2 for the fields marked (2) | required | |
| `id` | Job ID: lowercase letters, digits and `-`, beginning with a letter | required | 1–48 characters |
| `image` | An approved image under the policy's `imageRoot` | required | as `id` |
| `args` | The command. The first element is an absolute path in the image, or `/bundle` | required | 64 arguments, 8 KiB |
| `cpuLimitMillicores` | Processor time: 1000 is one core | 1000 | from 10 |
| `memoryLimitMiB` | Memory, including gVisor's own share (about 25–30 MiB) and `/tmp` | 256 | from 128 under gVisor |
| `maxProcesses` | Processes and threads | 64 | from 1 |
| `timeoutSeconds` | Time limit from the start | 60 | from 1 |
| `scratchLimitMiB` | Size of `/tmp`. It is memory, and counts against `memoryLimitMiB` | 64 | at most the memory limit |
| `outputLimitBytes` | Output kept on the host | 1 MiB | from 1024 |
| `bundleSha256` (2) | SHA-256 of the caller's file, lowercase hex | none | |
| `bundleMiB` (2) | Largest file accepted; disk is reserved for it. Required with `bundleSha256` | | from 1 |
| `workMiB` (2) | Size of the `/work` disk | none | from 8 |
| `outputMode` (2) | `capped` or `rolling` | `capped` | |
| `outputRateBytesPerSecond` (2) | Output rate above which the job's writes block | none | 1024 to 16 MiB |
| `httpEndpoint` (2) | `true`: the job may answer HTTP on a Unix socket ([below](#an-application-that-answers-requests)) | `false` | the policy must allow it |

Every upper bound comes from the policy. A request cannot set environment variables, mount host paths, enable a network, add devices or choose the runtime. The environment is `PATH=/usr/bin:/bin`, `HOME=/tmp`, `LANG=C` and the working directory is `/tmp`.

### The program file

The caller's program is one file. Nothing on the host interprets it: it is hashed, copied and mounted. What it is depends on the command:

- `"args": ["/bundle"]` runs it directly: a static executable, or a script whose interpreter is in the image.
- `"args": ["/bin/sh", "/bundle"]` runs it as a shell script.
- An archive is unpacked by the job itself, into `/work`, with a tool from the image.

An image that is used with a program file must contain an empty regular file `/bundle`; one used with a work disk an empty directory `/work`; one used with an HTTP endpoint an empty directory `/run/app`. They are the places the mounts go.

A program file is kept on the host under its hash after the job that brought it. A later request that names a stored hash gets that file and needs nothing in the spool: the same application can be started again, or many times, from one upload. A request that names a stored hash always gets the stored file, whatever is in the spool. The store is bounded by the policy's `programStoreMiB`; when it is full, the file that has gone unused for longest and that no job is using is deleted. With `programStoreMiB` 0 a file is deleted as soon as its last job has ended.

### An application that answers requests

A job has no network. With `httpEndpoint` it gets one way to be called: the directory `/run/app`, in which it creates the Unix socket `http.sock` and answers HTTP/1.1 on it.

- On the host the socket is `ENDPOINT_ROOT/JOB_ID/http.sock`. `ENDPOINT_ROOT` (the policy's `endpointRoot`, `/run/fortis-sandbox/apps`) belongs to root and can be entered by the node's group only, so the node is the only caller. No other user on the host can reach an application.
- The job's directory is a memory file system of its own: 64 KiB and 16 entries. It holds a socket; a job cannot fill the host's runtime directory through it. Nothing in it can be executed.
- Such a job's files are created without a permission mask (umask 0), because a socket can be connected to by another user only if that user may write it. The job is alone in its sandbox; the directory above decides who gets in.
- The job still cannot open any socket of the host, and cannot call out.
- The directory is removed with the job.

Whoever calls the socket must not trust what is there: the job owns its directory and can put a link in place of the socket. The node opens the object without following links, requires a socket owned by the job's user, and connects to that opened object ([the node's documentation](https://github.com/FortisNet/node/blob/main/docs/sandbox-control.md)).

A runtime image gives applications a language without their bringing it: the image holds the interpreter and its libraries, read-only and shared by all jobs. **features** lists the images a host offers and its processor architecture.

### Memory and disk

`/tmp` is memory. Only `/work` is disk. A job with 128 MiB of memory and a 100 MiB work disk can hold 100 MiB of files and still has its memory.

The work disk is mounted synchronously: a write returns when the data is on the host's disk. With delayed writes, data that has not been written yet counts against the job's memory limit, and a program that writes fast is killed for memory it did not ask for. Synchronous writes are slower; a program that writes many small pieces should collect them first.

### Output of a program that never stops

| Mode | When output passes `outputLimitBytes` |
|---|---|
| `capped` | The job is stopped. Its state is `output_limit` and the first `outputLimitBytes` are kept |
| `rolling` | The job continues. At least the newest `outputLimitBytes` are kept, at most twice that; older output is dropped |

With `outputRateBytesPerSecond`, the manager reads the job's output no faster than that rate. The pipe then fills and the job's `write()` blocks: the program is slowed down, not stopped. A job may write one second's worth at once.

A reader asks for output from a position in the stream, starting at 0, and continues from the `to` it was given. If the position has been dropped from a rolling job, the reply starts at the oldest kept byte and `skipped` says how many bytes were lost. A reader that keeps up with a rate-limited job loses nothing.

Output is not interpreted and may hold any byte.

## The record

`status` and every start reply return the job's record:

| Field | Meaning |
|---|---|
| `state` | `starting`, `running`, then one of `succeeded`, `failed`, `timed_out`, `cancelled`, `oom_killed`, `task_limit`, `output_limit`, `interrupted`. `cleanup_failed` needs an operator |
| `reason` | Why, where the state does not say (below) |
| `exitCode` | The program's exit status, or -1 |
| `timeoutSeconds` | The current time limit, after extensions |
| `outputBytes`, `outputDroppedBytes`, `outputMode` | Bytes written by the job, and how many of them are no longer kept |
| `httpEndpoint` | Whether the job has a socket directory |
| `cpuUsageUsec`, `memoryPeakBytes`, `oomKills`, `taskLimitHits` | What the job used |
| `cpuLimitMillicores`, `memoryLimitMiB`, `diskMiB` | What it reserved |
| `createdAtMs`, `finishedAtMs` | Wall-clock times |

| State | `reason` | What happened |
|---|---|---|
| `cancelled` | `requested` | Someone asked for the job to stop |
| `cancelled` | `broker_shutdown` | The broker stopped; it stops the jobs it started |
| `cancelled` | `host_shutdown` | The supervisor stopped, as when the host shuts down |
| `timed_out` | `deadline` | The time limit passed |
| `timed_out` | `watchdog` | The time limit passed and the supervisor, not the manager, stopped the job |
| `interrupted` | `manager_lost` | The job's manager died, or the host restarted while the job ran |
| `failed` | `bundle_missing` | No usable file was in the spool: absent, not a regular file, or larger than `bundleMiB` |
| `failed` | `bundle_mismatch` | The file's hash is not the one in the request. Nothing was run |
| `failed` | `work_setup` | The work disk could not be created |
| `failed` | `endpoint_setup` | The socket directory could not be created |
| `failed` | empty | The program exited with a status other than 0 |

A caller who paid for a job can tell from `state` and `reason` whether the job ended by its own doing or the host's.

A deadline is counted on the host's monotonic clock. No job survives a restart of the host: its record becomes `interrupted`.

## The broker's protocol

The node talks to the broker over a Unix socket, `/run/fortis-sandbox/node.sock`. One connection carries one request and one reply. The node's side, with the authentication of both ends, is described in [the node's documentation](https://github.com/FortisNet/node/blob/main/docs/sandbox-control.md); the framing is in [`lib/sandbox_wire.h`](../lib/sandbox_wire.h).

| Code | Operation | Request body | Reply body |
|---|---|---|---|
| 1 | start | The request | The record |
| 2 | status | Job ID | The record |
| 3 | stop | Job ID | The record |
| 4 | output | `ID POSITION` | One JSON line `{"from","to","skipped","total","state"}`, a newline, then at most 64 KiB of output |
| 5 | extend | `ID TOTAL_SECONDS` | The record |
| 6 | remove | Job ID | `{"removed":true}` |
| 7 | features | `features` | Protocol, operations, request versions, whether program files and endpoints are on, the processor architecture, the approved images, the policy's limits and what is reserved now |

- **extend** takes the job's whole time limit, counted from its start, not an addition. Repeating a request changes nothing. A limit cannot be shortened, and a finished job cannot be extended (`conflict`).
- **remove** deletes a finished job's record and output. A running job is refused (`conflict`).
- **output** is complete when `state` is a final state and `to` equals `total`.
- A broker older than an operation answers `bad_request` to it. **features** tells a caller beforehand what a broker supports.

## Installing

A host needs Linux with cgroup v2, the gVisor package built by [`sandbox/package_gvisor.py`](../sandbox/package_gvisor.py), and `mkfs.ext4` (e2fsprogs) and loop devices if jobs get work disks.

1. Install `fortis-sandbox` as `/opt/fortis-sandboxes/fortis-sandbox` and the gVisor files as `/usr/local/bin/runsc` and `/usr/local/bin/gvisor-bin/`.
2. Reserve user and group IDs for the jobs, 65,536 for each job that may run at once, in `/etc/subuid` and `/etc/subgid`:
   `fortis-sandbox:1048576:524288` for eight jobs.
3. Write the policy as `/etc/fortis-sandbox.json`, owned by root with mode `0600`, from [`sandbox/config/policy.example.json`](../sandbox/config/policy.example.json). Set `runtimeSha256` to the SHA-256 of `runsc`.
4. Put approved images under `/opt/fortis-sandboxes/images/NAME/rootfs`. Use root-owned directories with mode `0755` for the path through `rootfs` so gVisor's mapped process can traverse it. Keep approved image files writable only by their trusted owner. Each root needs empty directories `proc`, `tmp` and `dev`, and `work` and an empty file `bundle` as described above.
5. Give the node the socket and spool by setting these values in `/etc/fortis/orchestrator.conf`.

   ```
   FORTIS_NATIVE_SANDBOX_CONTROL=/run/fortis-sandbox
   FORTIS_NATIVE_SANDBOX_SPOOL=/var/lib/fortis-sandbox-spool
   ```

6. On a Fortis-init VM, create the root-owned marker `/etc/fortis/sandbox.enabled` and reboot. The boot script prepares the spool and socket directories. Fortis init starts the supervisor and broker and keeps their logs in `/var/log/fortis-sandbox.log` and `/var/log/fortis-sandbox-broker.log`.

   On an OpenRC fallback VM, create the spool with `install -d -o 10001 -g 10001 -m 0700 /var/lib/fortis-sandbox-spool`. Install and start [`fortis-sandbox.openrc`](../sandbox/config/fortis-sandbox.openrc) and [`fortis-sandbox-broker.openrc`](../sandbox/config/fortis-sandbox-broker.openrc), then restart the Node OS service. The broker's service creates `/run/fortis-sandbox/apps` at each start.

The orchestrator mounts the control directory read-only in the node worker and propagates new app endpoint mounts from the broker to the worker. Each endpoint belongs to its sandbox job. The node worker can connect to its socket and has no write permission on the endpoint directory. The spool is the only host directory, besides its data, that the node can write.

After the VM boots, verify the installed runtime and the supervisor's
heartbeat. The health report should show `ready` as true, and the broker
log should contain `"brokerReady":true`.

```sh
doas fortis sandbox doctor
doas fortis sandbox status
doas test -S /run/fortis-sandbox/node.sock
doas tail -n 20 /var/log/fortis-sandbox-broker.log
```

Run a short job from an approved image and verify its output before
using the sandbox for application traffic.

### The policy

| Field | Meaning | Default |
|---|---|---|
| `runtimeSha256` | SHA-256 of the runtime. A runtime with another hash is never started | required |
| `stateRoot`, `imageRoot`, `runtime`, `cgroupParent`, `uidBase`, `isolation` | Where things are | see the example |
| `maxJobs` | Jobs that run at once | 8 (at most 32) |
| `cpuBudgetMillicores`, `memoryBudgetMiB` | What all unfinished jobs together may reserve; also the largest single job | 4000, 4096 |
| `maxProcesses`, `maxTimeoutSeconds`, `maxScratchMiB`, `maxOutputBytes` | Largest values a request may ask for | 256, 3600, 512, 1 MiB |
| `spoolRoot`, `maxBundleMiB` | Where program files come from, and their largest size. Both or neither | off |
| `maxWorkMiB` | Largest work disk | off |
| `diskBudgetMiB` | Disk all unfinished jobs together may reserve: program file, work disk and output | off |
| `retainJobs` | Finished jobs kept | 64 (at most 96) |
| `endpointRoot` | Where jobs with an HTTP endpoint get their socket directory | off |
| `programStoreMiB` | Program files kept under their hash for later jobs. Not part of `diskBudgetMiB` | 0 |

The policy of an installation cannot change while its state exists: the manager refuses a policy that differs from the one it first saw. To change limits, stop both services, remove `/var/lib/fortis-sandboxes/policy.json`, and start them again.

## Operating

| Command | What it does |
|---|---|
| `fortis sandbox` or `fortis sandbox status` | Limits, what is reserved, and every kept job, as JSON |
| `fortis sandbox jobs` | Every kept job's record |
| `fortis sandbox job ID` | One job's record |
| `fortis sandbox output ID [POSITION]` | The job's kept output, from a stream position |
| `fortis sandbox stop ID` | Stop a job |
| `fortis sandbox remove ID` | Delete a finished job's record and output |
| `fortis sandbox doctor` | Check the installation: paths, ownership, the runtime's hash, reserved IDs, cgroup controllers |
| `fortis sandbox recover` | Clean up after jobs whose manager is gone |

The host's page `/sandbox`, linked from the first page, shows the limits, what is reserved and how many jobs are in each state. `/sandbox.json` is the same as data, refreshed every ten seconds. Neither names a job: IDs, arguments and output are not published.

A job in state `cleanup_failed` still holds its reservation. Its processes could not be killed or its disk could not be unmounted. `fortis sandbox recover` tries again.

Logs are `/var/log/fortis-sandbox.log` and `/var/log/fortis-sandbox-broker.log`. Job state is under `/var/lib/fortis-sandboxes/jobs/`, readable by root only.

## What the sandbox does not do

- No network for a job, inbound or outbound.
- No payment, identity or ownership between agents. That is the node's work.
- No result delivery other than the output stream.
- Jobs do not survive a restart of the host.

## Tests

| Test | Covers |
|---|---|
| `build/sandbox_spec_test`, `sandbox/tests/sandbox_cli_test.py` | The request, the policy and the generated runtime configuration. Part of `make test` |
| `make sandbox-runtime-test` | Real jobs under gVisor and under the plain runtime, in a disposable privileged container: limits, the program file, the work disk, output modes, deadlines, recovery |
| `make sandbox-runtime-test NODE=path/to/fortis_node` | Also the real node, unprivileged, against a root broker: every operation of the protocol, a Python application called through its socket, and a user who rents two sandboxes from the node, uploads applications and calls them by URL |
