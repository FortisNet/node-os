# Backup and restore

A backup is a plain folder: a copy of the node's database and a manifest
(`fortis-backup.manifest`) listing every file with its size and SHA-256.
Anything that can copy a folder can therefore move one: a volume snapshot,
`rsync`, object storage, another cloud. Nothing in it is specific to one
provider.

```sh
fortis data_backup       # capture a checkpoint while the node serves
fortis node_backup       # stop, copy the database directory, restart
fortis restore FOLDER    # restore a backup from here or elsewhere
```

- **`data_backup`** pins the committed primary and price logs at one point in
  time, then streams the checkpoint over an administrator-only socket while
  the node continues serving. It excludes other files in the database
  directory. An older node release without checkpoint support returns an
  error and continues serving.
- **`node_backup`** stops the node, takes its database lock, copies the full
  directory, and restarts the node. The node is down while the copy runs.
  Existing scripts can still call `fortis backup`. Backups taken before
  updates use the same manifest and restore procedure.
- **`restore`** checks the whole folder against its manifest before touching
  anything: a missing, changed or unlisted file, a path that leaves the
  folder, or an unsupported storage format is refused, and the node keeps
  running. It then moves the current database aside as a backup of its own
  (`...-before-restore`), copies the backup in, checks it again in place and
  starts the node. If the node does not come up healthy, the previous
  database is put back.

What a backup does not contain: the environment files (including
operator overrides and provider keys), the certificate account key,
certificates, or the key service's identity directory. Keep the key service's persistent volume to preserve
the DID across restarts. Portable identity recovery is separate from
a database restore. [Wallet continuity and recovery plan](wallet-recovery-plan.md)
It is not encrypted and not signed. The manifest proves a backup is complete
and undamaged; it does not prove who made it. Folders are readable by the
administrator only, and guarding a backup that leaves the host is the
operator's job.

## Scheduled off-host backups

Run [the backup plan runner](../tools/run-backup-plan.sh) from a scheduler in an
environment with `fortis`, `restic`, `flock`, and access to the backup spool.
The runner uses `fortis backup-dir` to read the host's backup directory.
Node OS sets this directory with `FORTIS_NATIVE_BACKUPS` in its orchestrator
configuration. For a container, `FORTIS_BACKUP_COMMAND` can name a wrapper
around `docker exec` that forwards both the directory query and the backup
command. Make the directory available to the runner at the reported path.
Initialize a private Restic repository and give the runner
`RESTIC_REPOSITORY`, a protected `RESTIC_PASSWORD_FILE`, any object-store
credentials, and a unique `FORTIS_BACKUP_HOST`.

Schedule it every six hours as a starting policy. The runner defaults to
online backups and retains 14 daily and eight weekly recovery points.
Set `FORTIS_BACKUP_KEEP_DAILY`, `FORTIS_BACKUP_KEEP_WEEKLY`, or
`FORTIS_BACKUP_MODE` to change the policy. A failed upload leaves the local copy
available for recovery. The runner promotes a Restic snapshot into the
restore set only after upload succeeds, then removes its local copy and
expires older snapshot references. Schedule `restic prune`
separately to reclaim repository storage. [Restic retention](https://restic.readthedocs.io/en/stable/060_forget.html)

For a restore drill, restore a Restic snapshot for the specific host and tag
`fortis-node-database` to a disposable machine. Run `fortis restore` with the
directory containing the manifest, then verify health and a known database
record. Match the node's original `FORTIS_KV_DURABILITY` setting when
restoring. Keep live DID recovery material separate from the drill.

Use DigitalOcean Droplet Backups for VM recovery. Automated Droplet backups
omit attached Volumes, so snapshot those separately. The same Restic runner
can upload the application backup to a private S3-compatible repository such
as Spaces. [Droplet backups](https://docs.digitalocean.com/products/backups/details/features/) ·
[Volume snapshots](https://docs.digitalocean.com/products/snapshots/how-to/snapshot-volumes/)
