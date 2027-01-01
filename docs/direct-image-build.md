# Direct Node OS image build

The default Node OS image profile is `single-disk`. It builds a
root-disk VM with Fortis init, first boot and reduced BusyBox, plus
AMD64 and ARM64 containers. It starts from signed Fortis root archives.
Use a previously tested image for recovery.

## Objective and scope

Build the Node OS root filesystem from an empty directory, and build the
x86-64 boot disk from an empty file. FortisNet supplies the image layout,
account defaults, boot configuration, and release verification. The direct
profile uses OpenRC and Tiny Cloud. The profiles below let us qualify each
replacement independently using the signed package snapshot.

The default uses the package locks in `image/package-locks/runtime/`,
the index pins in `image/apk-runtime-snapshot.conf`, and the archive pins
in `image/runtime-rootfs.conf`. Publish a new immutable snapshot when
package contents change.
The `FortisNet/packages` repository holds the package service and staging
scripts, with published APKs stored in its separately deployed snapshot
directory. See [the package snapshot workflow](sources.md#signed-apk-repository).

## Entry points and inputs

| Build mode | Outputs |
| --- | --- |
| Default `image/build-image.sh` | Single-disk Fortis VM with reduced BusyBox and both APK-free containers |
| `FORTIS_DIRECT_ROOTFS=1` | AMD64 and ARM64 containers built from fresh roots |
| `FORTIS_DIRECT_VM=1` | Fresh x86-64 QCOW2 with OpenRC and Tiny Cloud, plus both direct containers |
| `FORTIS_VM_INIT=1` | Direct VM with Fortis process 1 and Tiny Cloud provisioning |
| `FORTIS_VM_PROVISION=1` | Fortis init, base filesystem and accounts, and Fortis first boot |
| `FORTIS_VM_STATE_VOLUME=1` | Fortis provision VM with a required separate ext4 state volume |
| `FORTIS_VM_NO_APK=1` | State-volume VM and both containers without runtime APK tooling and keys |
| `FORTIS_VM_BUSYBOX=1 FORTIS_VM_NO_APK=1` | Detached state with reduced BusyBox, equivalent to `no-apk-busybox` |
| `FORTIS_VM_BUSYBOX=1 FORTIS_VM_NO_APK=1 FORTIS_VM_SINGLE_DISK=1` | Explicit equivalent of the single-disk default |

Pass the usual three arguments to [the image builder](../image/build-image.sh).

- `NODE_RELEASE` is the signed Node release directory. Both `x86_64/` and `aarch64/` contain `fortis-node`, `manifest`, and `manifest.sig`.
- `RELEASE_PUBLIC_KEY` is the public key that verifies the two Node release manifests. The APK repository has a separate public key and vendor keys under `image/`.
- `ORCHESTRATOR_RELEASE` contains `native-controller`, `fortis-keyd`, `controller.manifest`, and `keyd.manifest` in both architecture directories.

The build verifies the Node manifest signatures, the input architectures, and
that both Node binaries are from the same release version. It reuses the AMD64
tools image in [`image/kernel/Dockerfile.disk`](../image/kernel/Dockerfile.disk)
so it can run the packaged x86-64 Limine installer. The snapshot is fetched and
staged before the package and disk assembly container runs with networking
disabled. Docker Desktop must support AMD64 emulation on an ARM64 workstation.

## Root filesystem assembly

1. [`tools/stage_apk_snapshot.py`](../tools/stage_apk_snapshot.py) stages each architecture from the pinned URL after checking the repository index digest. [`image/install-signed-root.sh`](../image/install-signed-root.sh) authenticates the index and every requested APK offline, installs with package scripts disabled, and compares the APK database to the exact lock.
2. The first direct VM profile uses the full x86-64 lock. Later VM profiles apply the removals listed in `image/packages.*.remove`. Each direct container starts from a separate root with the explicit [container package list](../image/packages.container). The builder stages the union of the VM and container locks for x86-64 and then installs each lock independently.
3. [`image/prepare-fortis-layout.sh`](../image/prepare-fortis-layout.sh) creates the base files, accounts and directories for the direct containers and the Fortis provisioning VM profiles. Those profiles omit the four Alpine base, layout and release packages. [`image/prepare-image-root.sh`](../image/prepare-image-root.sh) adds the service accounts and the `alpine` operator using the existing numeric IDs. It checks for conflicts, locks passwords, sets shadow and home permissions, and restores wheel membership and the doas policy. VM provisioning supplies the operator's SSH key.
4. The root preparation restores the setuid BusyBox applet links. [`image/link-busybox-applets.sh`](../image/link-busybox-applets.sh) restores ordinary applet links from the packaged list and preserves paths already supplied by other packages.
5. The existing image assembly then installs the Fortis controller, key service, Node and public keys, service and firewall configuration, and `/etc/fortis-image` metadata. The container import keeps the current entrypoint, ports, stop signal, and `/var/lib/fortis` volume.

Keep account IDs compatible with installed package ownership and the existing
operator workflow. Do not copy SSH keys, cloud bootstrap state, or Fortis
identity keys from a running guest into the image.

## VM disk assembly

[`image/kernel/create-disk.sh`](../image/kernel/create-disk.sh) creates a
512 MiB raw GPT disk with 512-byte sectors. The 1 MiB BIOS boot partition
starts at sector 2048. The FAT32 EFI partition starts at sector 4096 and
occupies 262144 sectors. The ext4 root starts at sector 266240
and is the last partition, so the root-growth service can extend it when the
provider provisions a larger disk. The script checks the partition table,
partition types, start sectors, and remaining space, then reads the generated
root partition UUID.

[`image/kernel/prepare-vm-root.sh`](../image/kernel/prepare-vm-root.sh)
verifies the kernel checksums, writes the same root PARTUUID into Limine's
kernel command line, `/etc/fstab`, and `/etc/fortis-image`, and stages
`EFI/BOOT/BOOTX64.EFI`, `limine/limine-bios.sys`, `limine/limine.conf`, and
`vmlinuz-fortis`. The kernel mounts ext4 directly. The EFI partition is
mounted at `/boot` by its `EFI` label.

The first direct VM profile uses the OpenRC runlevels in [`vm-runlevels`](../image/files/vm-runlevels)
and the serial `ttyS0` and VGA `tty1` login prompts in
[`vm-inittab`](../image/files/vm-inittab). These prompts replace the seed's
provider-aware getty setup for the experimental VM. Qualify console behavior
on the target cloud before cutover. Tiny Cloud still handles networking, SSH
keys, and user data. The existing `fortis-grow-root` service grows the root
partition and ext4, so Tiny Cloud skips its own root expansion.

The disk builder makes separate FAT32 and ext4 filesystem images and copies
them into the raw disk. It uses `mke2fs -d` to populate ext4 directly from the
prepared directory, runs the packaged Limine BIOS installer, and checks GPT
and QCOW2 integrity. The outer builder compares the packaged kernel provenance
with the pinned kernel source and config before exposing the final QCOW2 and
checksum. `FORTIS_KERNEL_ARTIFACTS` can also point to an independent kernel
build for byte comparison.

## Verification handoff

**Completed on the macOS host.** Shell syntax checks included the script body
passed to the assembly container. Twenty-three existing tests passed across
snapshot staging, release artifact selection, pinned sources, and kernel
configuration and baseline checks. Local fixtures compared the account and
applet defaults against both cached release architectures and checked the
numeric ownership requests. Cached kernel and Limine artifacts were used to
verify the generated boot files and matching PARTUUID values. GPT arithmetic
and the `sfdisk` JSON validation passed against fixtures. A host attempt to
create a disk with macOS `gpt` failed with a permissions error.

**Docker qualification on 11 December 2026.** Both direct containers passed
the bundled-Node HTTPS smoke test, including Node seccomp and identity
persistence across restart. ARM64 ran on Docker Desktop, and AMD64 ran
against Docker inside a disposable x86-64 QEMU guest. The built images also
passed the shadow, operator home, and BusyBox ownership and mode checks.

The first QCOW2 build exposed a Limine requirement for a dedicated BIOS boot
partition. With the partition added, the disk checksum verified and all six
BIOS/UEFI and VirtIO block/VirtIO SCSI/NVMe checks passed with kernel
`6.18.66-fortis`. Logs and artifacts are under `dist/direct-qualification/`
in the qualification worktree. Two separate assemblies on the same runner
matched on package lists, file contents and metadata, and GPT layout after
accounting for generated timestamps, UUIDs, and APK log staging paths.

**DigitalOcean qualification on 11 December 2026.** The checksummed direct
QCOW2 booted on the disposable x86-64 512 MiB Basic Droplet in
`lon1`. Tiny Cloud selected DigitalOcean, provisioned SSH access and
networking, and the Fortis root-growth service expanded ext4 to 9.2 GiB.
The firewall was loaded and Node 0.0.10 served healthy HTTPS before and after
a reboot. The reboot changed the boot ID and preserved the DID, machine ID,
image commit, and running Node version. Reports are under
`dist/direct-qualification/digitalocean/`. The DigitalOcean Recovery Console displayed the boot log and login prompt.
Authenticated out-of-band recovery remains a release gate. The later
independent-runner comparison is recorded below.

To repeat qualification:

1. From the repository root, build the containers first using a fresh artifact directory.

   ```sh
   docker info
   mkdir -p "$PWD/dist"
   export FORTIS_IMAGE_DIR="$(mktemp -d "$PWD/dist/direct-containers.XXXXXXXX")"
   FORTIS_DIRECT_ROOTFS=1 ./image/build-image.sh "$NODE_RELEASE" "$RELEASE_PUBLIC_KEY" "$ORCHESTRATOR_RELEASE"
   ```

   Use the image tags printed by the script. Run `./image/test-container.sh IMAGE_TAG` on a native runner for each architecture. The smoke test needs a matching Docker daemon architecture even when the builder can cross-package both archives. Check the bundled Node becomes healthy over HTTPS and confirm rootfs ownership and modes in the built image.

2. With the same release inputs, build the experimental VM and both containers in a separate artifact directory.

   ```sh
   export FORTIS_IMAGE_DIR="$(mktemp -d "$PWD/dist/direct-vm.XXXXXXXX")"
   FORTIS_DIRECT_VM=1 ./image/build-image.sh "$NODE_RELEASE" "$RELEASE_PUBLIC_KEY" "$ORCHESTRATOR_RELEASE"
   ```

   Check the emitted QCOW2 checksum. Follow the [VM CI job](../.github/workflows/build.yml) to run [`image/test-boot.sh`](../image/test-boot.sh) with the exact `kernel.release` from the packaged kernel build. Start with BIOS/VirtIO block and UEFI/VirtIO block, then run all six BIOS/UEFI × VirtIO block/VirtIO SCSI/NVMe combinations. Retain serial and health reports. The test checks NoCloud SSH login, direct root mount and growth, firewall setup, and Node health.

3. Before changing the default release path, boot the QCOW2 on a disposable VM on the first target cloud. Check metadata and SSH key delivery, network and console access, disk growth, persistence after reboot, and Node health. Rebuild from the same staged inputs on a clean runner and compare the package inventory, root file contents and metadata, and disk layout. Keep the previous signed release available while qualifying the new path.

When a check fails, isolate the first failing layer. Package verification or
root installation is common to all direct artifacts. Console, GPT, Limine or
mount failures belong to the VM path. Once Linux is booted, inspect the serial
log, then inspect the configured init and provisioning profile.


## Fortis VM profiles

[`fortis-init`](../image/kernel/fortis-init.cpp) starts as process 1. It
reaps and restarts services, sets up the serial and VGA login prompts and
ends services on shutdown. It also listens for the hypervisor’s ACPI power
button so a provider-initiated shutdown can stop services and unmount the
boot and state volumes. [`vm-start.sh`](../image/files/vm-start.sh)
prepares mounts, cgroup v2, mdev, root expansion and the firewall. SSH,
chrony and Node start after successful one-shot configuration. Review the
console plus `/var/log/fortis-orchestrator.log`, `fortis-clock.log` and
`fortis-sshd.log` in the guest.

Fortis first boot runs `dhcpcd` on the primary hardware uplink. On
DigitalOcean the default is `eth0`, since a standard Droplet can also
have a VPC interface on `eth1`. An explicit `/etc/fortis/uplink`
takes priority. Other guests with multiple uplinks require that setting.
DigitalOcean provisioning uses the link-local metadata endpoint.
If provisioning fails, inspect `/var/log/fortis-provision.log` or the
provider console. The console also shows the ED25519 host key fingerprint
after key generation, which can be checked before the first SSH connection. The
NoCloud provider expects a read-only disk with the filesystem label
`CIDATA`, a JSON `meta-data` file and an optional `user-data` file.
Use the following shape, replacing the key placeholder with an OpenSSH
public key.

```json
{
  "local-hostname": "fortis-node",
  "public-keys": ["ssh-ed25519 AAAA..."]
}
```

Only a user-data file headed by `#fortis-settings` is consumed as Fortis
configuration. The resulting hostname and SSH keys live on the VM root
disk, and subsequent boots retain them. Other provider profiles still use
their existing qualified image while their provisioning is evaluated.
The DigitalOcean metadata reader was checked against the live test Droplet.
Qualify a fresh VM with Fortis init and first boot on DigitalOcean before
changing the release default.

## State volume, replacement and rollback

For a **new machine with only a root disk**, choose `single-disk` in the
build workflow, or set `FORTIS_VM_NO_APK=1 FORTIS_VM_BUSYBOX=1
FORTIS_VM_SINGLE_DISK=1` when running `image/build-image.sh`. This selects
the signed APK-free roots and stores keys, certificates and data in
`/var/lib/fortis` on the root filesystem. CI boots and reboots it without
a second disk. The build rejects an explicit `FORTIS_VM_STATE_VOLUME=1`
in this mode. Keep a recoverable backup before replacing the root disk.

With a state-volume image, repeated root remounts after the EFI mount
and before the SSH fingerprint can indicate a missing state volume.
Check the disk labels and the image profile in the recovery console.
Restore the original state volume on an existing node. Starting from
empty state can create a new identity. Never run two copies of one identity.

The EFI system partition at `/boot` uses VFAT. Its entry in `/etc/fstab`
selects `iocharset=iso8859-1,utf8=1` for case-insensitive lookups and
UTF-8 filename conversion. See the [Linux VFAT mount options](https://docs.kernel.org/filesystems/vfat.html).
The hosted boot tests set `FORTIS_BOOT_CHECK_EFI=1` to look up the
uppercase EFI loader by its lowercase path and check the serial log for
the charset warning. These options leave the ext4 root and node data alone.

See the [rollout runbook](state-volume-rollout.md) for DigitalOcean
provisioning, verified recovery exports and rollback after writes.

Build the source with `FORTIS_VM_STATE_VOLUME=1` and the replacement
with `FORTIS_VM_NO_APK=1`. Each boot needs exactly one dedicated ext4
volume labelled `fortis-state`. Node OS mounts it at `/var/lib/fortis`,
checks its layout marker before starting the Node, and unmounts it on
shutdown. It accepts an empty newly formatted volume and initializes
the marker.

To migrate from a single-disk `fortis-provision` VM, power it off cleanly
and export a standalone QCOW2. Keep the original disk as a recovery copy.
Create a new state disk with room for the current state and future writes.

```sh
./image/migrate-vm-state.sh STOPPED.qcow2 NEW_STATE.ext4 SIZE_MIB
```

The migration mounts the source read-only, checks its filesystem and
copies state with ownership, modes, timestamps, extended attributes and
links. It checks the new ext4 filesystem before exposing it at the output
path. Provision the replacement root separately with the operator's SSH
keys and any site settings. Boot a `state-volume` VM on the migrated disk
first and verify its identity and representative data. Use that
`state-volume` root as the rollback root for the `no-apk` cutover so that
writes made after migration remain on the same volume.

Verify both complete image sets using the [release signing instructions](release-signing.md).
Keep the previous signed root disk available. Provision new access and
any site-specific settings on the replacement root. Stop the original
VM cleanly, move the state volume, and start the replacement. Verify
the node identity, HTTPS health and representative persisted data. For
rollback, stop the replacement before moving the volume back to the
previous VM. A prior release must understand the current state format.
Keep a state snapshot from before any release that changes that format.

[`image/test-vm-replacement.sh`](../image/test-vm-replacement.sh) exercises
the sequence using a new disposable ext4 volume. It checks different
root and boot IDs, the same Node identity and test data, health after
each boot, absence of APK in the replacement, and final ext4 consistency.

```sh
FORTIS_MIGRATION_SOURCE=SINGLE_DISK.qcow2 \
  ./image/test-vm-replacement.sh SOURCE.qcow2 KERNEL_RELEASE REPLACEMENT.qcow2 KERNEL_RELEASE NEW_REPORT_DIR
```

The full BusyBox package in the current signed snapshot still supplies
shell and recovery tools. `FORTIS_BUSYBOX_PROFILE=vm` builds the smaller
x86-64 source candidate using [the VM applet list](../image/busybox/vm-applets).
The build checks the selected applets and records a digest of the list in
its provenance. The package lock gives the reduced candidate a separate revision. The offline
[signing runner](../tools/sign-apk-snapshot.sh) takes the verified reduced
artifacts as an optional third argument and adds those packages to the x86-64
index alongside the standard revision. The extra APKs are `busybox`,
`busybox-binsh`, `busybox-suid` and `ssl_client` at the reduced revision.
Stage the resulting snapshot through FortisNet/packages and commit its new index digests before selecting
`FORTIS_VM_BUSYBOX=1`. Verify the full image using those exact signed inputs.
The containers keep standard BusyBox. The `no-apk` and `no-apk-busybox`
profiles omit APK tooling and keys in both container architectures and the
VM. Upgrade those containers by replacing the image while retaining the
`/var/lib/fortis` volume. The direct build emits a `*.sources.tsv` file for
each root with the exact installed package versions. It records the
original URL and digest for inherited Alpine packages in fallback profiles.

Test the container transition with a fresh disposable data volume.

```sh
FORTIS_TEST_REPLACEMENT_IMAGE=NO_APK_IMAGE ./image/test-container.sh ORIGINAL_IMAGE
```

The manual Actions build accepts the corresponding `image_profile` and
runs the existing SBOM and six-boot jobs. Select `no-apk-busybox` once
the signed snapshot containing the reduced revision is pinned. Manual
runs use a qualification build even when dispatched on a tag. The VM
checks exercise the ACPI power button on profiles using Fortis init.
The Fortis provisioning checks run
QEMU inside a Docker container with networking disabled. They enable
`FORTIS_BOOT_DHCP_ROUTE=1` to verify that DHCP supplies a default IPv4
route and a resolver address. Publish from a clean committed
tree after hosted rebuild, cloud boot and recovery qualification and the
normal signing and provenance gates.


## Qualification records for the later profiles

The `dist/host-init-qualification/` directory in the qualification worktree
holds the local build logs, disk checksums, package lists, serial captures and
health reports. The original cloud report is under
`dist/direct-qualification/digitalocean/`.

The reduced direct containers have 30 packages per architecture. The VM
profiles retain the full BusyBox revision until the separately pinned
reduced option is selected. The reduced x86-64 BusyBox builds reproducibly
with 113 applets, compared with 304 in the standard build. Both revisions
were staged together in a complete snapshot signed with a disposable
qualification key. The loopback HTTPS test used the normal downloader and
offline root installer to build the VM and both containers. The test VM
selected the reduced revision and the containers selected the standard one.
Keep those artifacts for local tests only.

The local replacement and rollback harness verified the same identity and
state proof across three boots on two root disks, including replacement
with the reduced BusyBox profile. The replacement served
without host APK, and the detached state volume passed read-only ext4
verification. The DigitalOcean reference VM continued to serve Node 0.0.10.

An independent AMD64 QEMU guest with a fresh Docker daemon rebuilt the
`ac7ca6f` no-APK profile from the same signed inputs used on Docker Desktop.
The package inventories, GPT geometry, VM root and EFI contents, both
container roots, and container runtime configuration matched. The comparison
accounted for generated UUIDs, timestamps, APK staging paths and the Docker
daemon's representation of empty default config values. AMD64 passed the
container smoke test in that guest. ARM64 passed on Docker Desktop.
The reports are `clean-runner/result.json`, `clean-runner-retry/serial.log`
and `committed-arm64-smoke.log` under the qualification directory.


The final local no-APK boot matrix used the controller with the bounded
process-start check. All six BIOS/UEFI and VirtIO block/VirtIO SCSI/NVMe
combinations passed, including reboot with the same node identity, SSH,
firewall, root growth, DHCP route and resolver setup, and Node health.
The seeded fallback also passed BIOS/VirtIO block. See
`controller-exec-check/matrix/` and `seeded-control/boot/`.

The reduced BusyBox VM from the disposable-key signed snapshot also
passed all six boot and reboot combinations. Its boot reports confirmed
the reduced applet profile, DHCP route and resolver address, mounted
state volume and absence of host APK. The reports are under
`busybox-final-signed-qa/matrix/`. Before default cutover, repeat the
cloud test with the exact release candidate and run the production image
signing and provenance workflow.


## DigitalOcean Fortis first-boot and recovery trial

On 11 December 2026 the qualification Droplet was rebuilt with the
`5bf2d3a` Fortis provisioning image. Its BIOS boot reached Fortis init
and grew ext4 to 9.2 GiB. SSH and Node stayed unavailable because the
original uplink selection rejected the standard two-interface layout.
The DigitalOcean Recovery Console booted the provider ISO and gave a
rescue shell. The shell found `eth0` and `eth1` and mounted the installed
ext4 root with `ro,noload`. The installed image had completed root growth
and had yet to write the first-boot marker.

The supported `/etc/fortis/uplink` override on the recovered root let
the Droplet finish bootstrap. The public host-key fingerprint shown on
the provider console matched the SSH connection. Once the Node was
healthy, the two scripts from `da94414` were installed in place and
checked by SHA-256. The override and first-boot marker were preserved in
a backup directory and moved out of the active boot paths. A normal
reboot then chose `eth0` automatically, reapplied provider metadata,
restored SSH and the firewall, and served Node 0.0.10 over public HTTPS.
The new boot ID differed while the DID, machine ID, and operator key
stayed the same. This live check used the repaired installed disk.
The corrected QCOW2 then booted from a fresh disk on that same Droplet
as `test4-node-os-x86_64-da94414ca2cb-direct-init-provision`. It selected
`eth0` automatically, installed the operator key from DigitalOcean
metadata, grew ext4 to 9.2 GiB, and started the firewall and Node 0.0.10.
The new ED25519 host key was checked against the DigitalOcean console
before connecting through SSH. A normal reboot preserved that host key,
the operator key, and the new node identity. Public HTTPS returned 200
before and after the reboot. No rescue-shell changes or uplink override
were used for this fresh image. Evidence is in
`dist/digitalocean-fortis-qualification/fresh-test4/summary.json`.

The provider's initial power-off waited for its forced-shutdown fallback.
A read-only check of the unmounted EFI partition found the FAT dirty flag.
The check left the filesystem unchanged. Both EFI boot files were still
present after remount and the public health endpoint remained healthy.

Local evidence is under `dist/digitalocean-fortis-qualification/`,
including `automatic-reboot-summary.json`, the guest and HTTPS health
reports, the two deployed script digests, and `efi-read-only-check.txt`.


## Signed snapshot and default-image gates

The reduced x86-64 package revision is `1.37.0_p1-r1`. The repository
snapshot includes the standard BusyBox revision used by the containers
and single-disk VM. The production APK key signed both architecture
indexes locally. The SHA-256 manifest and package trees are in
`dist/busybox-release-qualification/production-signed-snapshot/`.
The normal downloader and offline installer can qualify an unpublished
snapshot through a local HTTPS mirror and a disposable copy of the
source tree.

The `single-disk` default keeps persistent state on the VM disk. The
`no-apk-busybox` profile requires a separate ext4 volume labelled
`fortis-state` on first boot and after replacement. Use the state-volume
replacement and rollback checks for that profile.

### Qualification of the signed snapshot and test5 image

Both container architectures passed smoke tests. The reduced BusyBox VM
and the single-disk Fortis provisioning VM each passed all six
BIOS/UEFI and VirtIO block/VirtIO SCSI/NVMe combinations, including a
reboot and ACPI power off. The reduced VM also preserved identity and
state across image replacement and rollback. Separate clean AMD64
rebuilds of both profiles matched the container roots and runtime
configuration, VM root and EFI contents, package inventories and GPT
geometry.
The comparison accounted for generated IDs, timestamps and the port
of the temporary HTTPS mirror.

DigitalOcean rebuilt the qualification Droplet with
`test5-node-os-x86_64-9eca3093ff44-direct-init-provision`, using the
existing published snapshot. The recovery console displayed the fresh
ED25519 fingerprint. Fortis provisioned SSH, selected `eth0`, installed
the default route and DNS resolver, grew the root to 9.2 GiB and started
the firewall. DigitalOcean showed the Droplet powered off within 12
seconds of the control panel action. The next boot had a new boot ID
with the same host key, operator key and Node identity. Public HTTPS
returned 200 before and after, and the kernel reported no filesystem
recovery warnings. The qualification record is in
`dist/digitalocean-fortis-qualification/fresh-test5/summary.json`.

The signed snapshot was published as `2026-12-11.1` and
[`image/apk-snapshot.conf`](../image/apk-snapshot.conf) pins its two
verified HTTPS indexes for the older profiles. The current
`single-disk` default uses the reduced Fortis x86-64 revision and
signed root archives. The OS release pipeline produces its own signed
checksums, SBOMs and build provenance.

## DigitalOcean distribution selection, 1 January 2027

All nine **Select Distribution** choices passed a fresh boot on NYC1
with a single-disk x86-64 QCOW2, one regular vCPU, 512 MiB RAM, a 10 GiB
disk, the default VPC and an SSH key. For each test, the Recovery Console
showed the host fingerprint, authenticated SSH reported kernel
`6.18.66-fortis`, and HTTPS on the public IPv4 address returned 200 with
certificate verification enabled. Allow time for first boot after IP
assignment. Debian needed a retry before HTTPS was ready.

| Import selection | Node OS build | Vendor cloud-config `system_info.distro` | SSH host key shown at guest uptime |
| --- | --- | --- | --- |
| Other | 0.19.0 | absent | 18.7 s |
| Fedora | 0.19.0 | `fedora` | 17.2 s |
| Ubuntu | 0.19.0 | `ubuntu` | 17.2 s |
| Debian | 0.19.1 | `debian` | 17.3 s |
| Arch Linux | 0.19.1 | absent | 19.0 s |
| CentOS | 0.19.1 | `rhel` | 18.0 s |
| Rocky Linux | 0.19.1 | absent | 17.8 s |
| AlmaLinux | 0.19.1 | absent | 17.4 s |
| RancherOS | 0.19.1 | absent | 18.9 s |

The edge release changed from `d224dac5964b` to `2e4c0a0e55f0` after
Ubuntu. Both revisions have the same `vm-start.sh`, `vm-provision.sh`
and `fortis-provision.cpp`. The table records individual observations
on those builds. HTTPS readiness was checked separately.
The Other and Fedora vendor data came from a second pair of boots.

Use **Other** for new imports. Several selections produce the same
vendor setting, and Fortis provisioning ignores vendor cloud-config.
The [operator console](commands.md#the-console-fortis) automatically shows
the vendor profile when available. An absent field cannot identify **Other**.
