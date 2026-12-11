# Direct Node OS image build

This handoff covers the experimental build in the `image/direct-node-os-rootfs`
worktree, based on Node OS v0.8.0 (`8a1040c`). The work is local to that branch.
The release build still defaults to its Alpine cloud QCOW2.

## Objective and scope

Build the Node OS root filesystem from an empty directory, and build the
x86-64 boot disk from an empty file. FortisNet supplies the image layout,
account defaults, boot configuration, and release verification. OpenRC,
Tiny Cloud, and the existing node startup and update behavior still apply.
This is an image assembly change. The existing package builds and
distribution format still supply the binaries.

The package locks and `image/apk-snapshot.conf` continue to pin the current
FortisNet snapshot. A fresh snapshot is needed when package contents change.
The `FortisNet/packages` repository holds the package service and staging
scripts, with published APKs stored in its separately deployed snapshot
directory. See [the package snapshot workflow](sources.md#signed-apk-repository).

## Entry points and inputs

| Build mode | Outputs |
| --- | --- |
| Default `image/build-image.sh` | Existing seeded x86-64 QCOW2 and seeded AMD64 and ARM64 containers |
| `FORTIS_DIRECT_ROOTFS=1` | AMD64 and ARM64 containers built from fresh roots |
| `FORTIS_DIRECT_VM=1` | Fresh x86-64 QCOW2 and both direct containers |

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
2. The VM uses the complete x86-64 lock. Each direct container starts from a separate root. Its lock excludes `fortis-linux` and `fortis-limine`, since it uses the host kernel. The image builder reuses the staged x86-64 snapshot across its two roots.
3. [`image/prepare-image-root.sh`](../image/prepare-image-root.sh) supplies the accounts and IDs previously created by the cloud seed and package scripts. The additions are `klogd`, `chrony`, `dhcpcd`, and the existing `alpine` operator account. The Alpine base package already supplies `root`, `sshd`, and group `shadow`. The script checks for name and numeric ID collisions, locks the root password, sets the shadow file and operator home ownership and modes, and restores the wheel membership and doas policy. The `alpine` account has no usable password hash. On a VM, Tiny Cloud provisions the operator's SSH key.
4. The root preparation restores the setuid BusyBox applet links. [`image/link-busybox-applets.sh`](../image/link-busybox-applets.sh) restores ordinary applet links from the packaged list and preserves paths already supplied by other packages. The seeded build uses the same helper through `apply-snapshot-root.sh`.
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

The VM uses the OpenRC runlevels in [`vm-runlevels`](../image/files/vm-runlevels)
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
QCOW2 booted on the disposable x86-64 512 MiB Basic Droplet in London
(`lon1`). Tiny Cloud selected DigitalOcean, provisioned SSH access and
networking, and the Fortis root-growth service expanded ext4 to 9.2 GiB.
The firewall was loaded and Node 0.0.10 served healthy HTTPS before and after
a reboot. The reboot changed the boot ID and preserved the DID, machine ID,
image commit, and running Node version. Reports are under
`dist/direct-qualification/digitalocean/`. Provider console recovery and a
clean-runner rebuild comparison remain pending before release cutover.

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
log and OpenRC dependencies before changing Tiny Cloud or the Fortis runtime.
