# Automatic rollback after a node update

Node OS runs the Fortis node executable. The executable is the program. Its
database is on a separate persistent volume. A rollback switches which program
runs on that volume. It keeps the current contents of the volume.

## What happens during an update

1. Node OS downloads the release, verifies its signature and executable
   checksum, and runs a preflight with temporary data. If this step fails,
   the existing node can keep serving.
2. The existing node stops accepting new work and finishes work it has already
   started within its shutdown budget. Node OS takes a backup and starts the
   candidate on the same volume. Releases that use host interface 2 first
   answer readiness checks on a private listener.
3. Once the candidate serves requests, Node OS observes it before accepting
   the release. Loss of readiness, sustained regressions detected during
   observation, or too little evidence to complete observation can cause an
   immediate rollback. See [release verification and readiness](releases.md#rollback-and-database-recovery).
4. After acceptance, the previous signed executable remains available as a
   recovery target. This is when the additional crash watch begins.

## What happens if the accepted release starts crashing

The watch lasts **30 minutes by default**. The keeper, the process that owns
the node's listening sockets and launches the node, reports unexpected exits.
The supervisor restarts the candidate after the first and second exits.
**Three distinct unexpected exits observed within 60 seconds** during the
watch trigger a rollback. Operator stops and normal host shutdowns are
expected exits. The crash count and recovery target live on the host's
persistent state volume. A controller restart can pick up recorded exits.

On rollback, Node OS records the recovery in its on-disk journal, checks the
signature and checksum of the recovery release, and quarantines the failed
executable. It records the hash of the failed release's manifest too. The
next scheduled update check can skip that exact release using the signed
index before it reaches the download step. Both failure records
survive restarts. A newer compatible release with a different verified
executable can still be installed.

The recovery program opens the existing database and must pass readiness.
If an authenticated catalog probe is configured, recovery requires it too.
If the machine is interrupted during recovery, Node OS can resume it from
the journal. If recovery cannot complete, the controller keeps the journal
and reports the failure for operator attention. Pending recovery keeps the
failed release quarantined.

The watch needs a previous verified release. A new install with no usable
predecessor and a crash outside the watch use the normal supervised restart
policy. Errors that leave a process running continue to be assessed by the
existing update observation checks during promotion. The post-promotion
trigger described here counts unexpected exits.

### Settings and operator checks

The optional setting `FORTIS_NATIVE_ROLLBACK_WATCH_SECONDS` in
`/etc/fortis/orchestrator.conf` controls the length of the watch for future
promotions, from 60 to 86,400 seconds. The crash count and 60-second interval
are defined alongside the update controller. Turning off automatic downloads
with `fortis auto-update off` leaves rollback protection active for a
manually installed release as well.

Use these commands if your Docker container is named `fortis-node`.

```sh
docker exec fortis-node fortis status
docker exec fortis-node fortis auto-update status
```

The dashboard's release history and `/node.json` show a failed release with
result `rolled-back` and reason `post-promotion-crash-loop`. The active
release and its checksum are also visible in `/releasesz`. Keep the signed
packages and investigate the failure before using the administrator's
explicit `fortis retry FOLDER` command.

### Why acknowledged writes survive

An acknowledged write is one the node told a client had succeeded. In the
Docker test, the candidate creates a device credential, and the recovered
binary accepts that same credential on the catalog API. A database restore
would instead return the volume to the time the backup was made, so use
[backup restore](backup.md) as an explicit operation when needed.

A release that changes the storage format needs a compatibility test before
publication. Have the candidate write real data, then run the previous
binary against that same data and prove it can read and continue writing.
Use additive migrations during the recovery window and schedule destructive
changes separately.

## Repeat the crash-loop test in Docker

Run this on a development computer with Docker running, Python 3 and
OpenSSL installed, and the `node-os` and `node` repositories cloned as
siblings. The script uses the real native node and a temporary Docker volume.
It never invokes the production release store.

1. Prepare two native node release folders for your Docker CPU architecture.
   Each folder needs `fortis-node` and its `manifest`. Use different
   executables with a compatible database format. Use a host-interface-2
   build for the candidate to exercise private readiness. Follow the native
   build steps in [the local Docker manual](https://github.com/FortisNet/node/blob/main/docs/manual-docker-test.md#5-build-sign-and-install-the-node-from-your-checkout).
2. Build the development image from the root of your `node-os` checkout.

   ```sh
   ./image/build-dev-image.sh fortis-node-os:late-rollback-lab
   ```

3. Run the test with the two folder paths. Replace the two example paths with
   the folders containing your own built binaries.

   ```sh
   python3 tests/post_promotion_rollback_smoke.py \
     --image fortis-node-os:late-rollback-lab \
     --baseline /path/to/previous-release/ARCH \
     --candidate /path/to/candidate-release/ARCH \
     --report build/late-rollback/report.json
   ```

4. Look for a message that the candidate passed observation, three
   unexpected exits with distinct process IDs, recovery of both
   credentials, and a fresh signed index check that skipped the failed
   release without downloading it. Open the JSON file and check
   `"passed": true`. The script removes its temporary containers and
   volumes on exit. It uses a disposable signing key and local certificate
   authority. Your existing node and its data are left alone.
