# Roll out Node OS with a separate state volume

The x86-64 `state-volume`, `no-apk`, and `no-apk-busybox` images expect
one ext4 device labelled `fortis-state`. Fortis init mounts it at
`/var/lib/fortis` before starting the Node. It contains the database,
identity keys, certificates, and controller state. The boot disk holds
the OS, SSH host keys, and site settings such as an uplink override.

## New installations

On DigitalOcean, use the [Terraform configuration](../deploy/digitalocean)
to create the volume and attach it in the Droplet create request. For other
qualified VM providers, attach an empty ext4 volume with the
`fortis-state` label before the first boot. A newly formatted volume can
contain the ext4 `lost+found` directory. Fortis writes the state layout
marker when it initializes the volume.

## Migrate an existing single-disk VM

1. Obtain and verify two complete image sets with the
   [release verification instructions](releasing.md). Use a compatible
   `state-volume` image as the rollback root and use the selected APK-free
   image as the replacement. Record the serving Node version, DID, machine
   ID, and a representative data check. Save the operator key and any root
   settings you need to reapply.
2. Stop the original VM cleanly and export its full boot disk. Keep the
   original powered off or keep a verified, restorable independent copy.
   Preserve the backup's checksum and test that you can open or restore the
   backup before replacing a provider boot disk.
   On DigitalOcean, use the [recovery ISO and console](https://docs.digitalocean.com/products/droplets/how-to/recovery/recovery-iso/)
   for an offline export. Identify the boot disk and the attached storage
   from the provider and guest device metadata. Keep the boot disk
   unmounted during export. Verify the complete compressed archive before
   decompressing or transferring it.
3. Create a new state disk from the stopped image. Size it for current
   Fortis state and future writes. The tool checks the root filesystem,
   reads it without journal replay, copies ownership, modes, timestamps,
   hard links, and extended attributes, then checks the new filesystem
   before exposing the output. The input backup stays read-only.

   ```sh
   ./image/migrate-vm-state.sh stopped.qcow2 fortis-state.ext4 10240
   # For a decompressed, whole-disk export from the recovery ISO:
   ./image/migrate-vm-state.sh --raw stopped.raw fortis-state.ext4 10240
   ```

   Attach the resulting ext4 image as a whole data disk. For a provider
   that accepts only managed block volumes, provision a dedicated volume
   at least as large as the ext4 image and transfer the image using the
   provider's recovery environment. Verify the destination's provider
   volume ID, size, and guest device mapping. Keep it unmounted during
   the transfer. Check the resulting ext4 filesystem and label before
   attaching it to Node OS. Expand the ext4 filesystem offline if the
   managed volume is larger than the image.
4. Boot the `state-volume` rollback root with the migrated volume first.
   Provision SSH access and restore any site settings needed on the new
   root. Verify the SSH host key in the provider console, then check
   HTTPS health, the DID and machine ID, the mounted volume, and the
   representative data. Resolve mismatches before you permit writes.
5. Stop that VM cleanly. Replace its root with the APK-free image, or
   move the volume to a new VM with that image. Keep one active owner
   of the state volume. Recheck HTTPS, identity, and the data check.
   Write and verify a small state marker or take a new Fortis data
   backup, then reboot and verify that the new write survives.

## Roll back after the replacement has served traffic

Stop the replacement cleanly. Use the earlier `state-volume` root with
the **current** state volume. Keeping this volume preserves writes
made after migration. An original single-disk root would serve the old
copy of the data. Only use it for disaster recovery with an explicit
decision about how to recover those later writes.

Verify a fresh SSH fingerprint for a rebuilt root, public HTTPS health,
the same Node identity, and the write or backup recorded on the
replacement. If the update changes the state format, check compatibility
before rollout and keep a separate pre-change state backup.

The [local migration and rollback test](direct-image-build.md#state-volume-replacement-and-rollback)
checks this sequence with a disposable volume.
