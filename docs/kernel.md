# Building and booting the Node OS kernel

The x86_64 release disk boots upstream Linux 6.18.66 with the device support
from Alpine's `linux-virt` build. Limine selects the FortisNet kernel first
and offers the original Alpine entry for recovery. Container images use
their host kernel.

Read the [cloud provider requirements](../CLOUD_PROVIDERS_REQUIREMENTS.md)
before changing any driver. That matrix describes hardware and import paths
to qualify on each provider. A QEMU boot exercises the emulated machine
only. Real-provider boots are tracked separately.

## Configuration provenance

[config.x86_64.baseline](../image/kernel/config.x86_64.baseline) is the exact
file `/config-6.18.58-0-virt` on the FAT EFI System Partition of the
SHA-512-pinned Alpine 3.24.3 x86_64 tiny disk. Alpine mounts that partition at
`/boot`. Its SHA-256 is recorded in
[config.x86_64.baseline.sha256](../image/kernel/config.x86_64.baseline.sha256).
The [source pin and signature evidence](sources.md#linux-61866-provenance)
cover the upstream kernel tarball.

[config.x86_64](../image/kernel/config.x86_64) is the full configuration
after upstream `olddefconfig` with the builder's compiler. The disk keeps
Alpine's drivers, modules, filesystems and initramfs boot path. It uses the
`-fortis-baseline` suffix, clears Alpine's private module signing key path,
and turns off automatic module signing. Module signature verification
remains compiled in. The toolchain uses GCC 13.3 with the x86 cross target,
binutils 2.42 and pahole 1.25. The compiler wrapper keeps native CPU tuning
and target userspace headers out of probes on both builder architectures.
The upstream patch and toolchain change their
generated capability symbols. The offline config test checks the original
hash and compares the baseline's selected features against the derived
config.

The builder fixes the release timestamp, the user and host strings, the
build number, locale and debug paths. The GCC latent-entropy plugin uses a
stable compiler seed per C source file. This prevents the plugin from changing
the compiled bytes between runs and keeps the feature available. BTF
encoding uses one pahole worker to keep type IDs stable. Module archives
use a stable ordering, timestamp and ownership. The build fails if
`olddefconfig` changes the checked-in configuration.

## Build twice in clean trees

Run from the repository root. Docker builds the toolchain separately and
resolves it to a full image ID. Both kernel builds use that same image ID,
fresh source trees and network-disabled containers. Keep the ID with the
result when comparing two builds. The toolchain recipe itself acquires
Ubuntu packages during preparation.

```sh
docker build -t fortis-kernel-toolchain:local - < image/kernel/Dockerfile
toolchain=$(docker image inspect fortis-kernel-toolchain:local --format '{{.Id}}')
./image/kernel/build-kernel.sh "$toolchain" dist/kernel/build-a
./image/kernel/build-kernel.sh "$toolchain" dist/kernel/build-b
cmp dist/kernel/build-a/SHA256SUMS dist/kernel/build-b/SHA256SUMS
cat dist/kernel/build-a/SHA256SUMS
```

The comparison covers the bootable `bzImage`, the packaged module tree,
the kernel release, and build provenance. That is a kernel reproducibility
check. The finished QCOW2 also contains an Alpine filesystem and the node
release, whose image reproducibility is a later milestone.

When updating the Linux pin, regenerate the full config in the same
toolchain. Start with the committed configuration, run `make ARCH=x86
CROSS_COMPILE=x86_64-linux-gnu- CC=/kernel-cc olddefconfig` with
[the compiler wrapper](../image/kernel/compile-x86.sh) mounted at `/kernel-cc`,
review `scripts/diffconfig` and commit the result. Keep the original Alpine
reference separately from that update. Repeat both builds and the boot matrix.

## Assemble the release disk

Use [the normal image assembler](../image/README.md#the-node-host-image).
It builds the pinned kernel itself, or verifies the source, configuration
and checksums of a prebuilt directory supplied by CI. After assembling the
Alpine filesystem it installs the matching modules, builds an initramfs
using the disk's Alpine features, then adds the first Limine menu entry in
the EFI System Partition. The ext4 root uses Alpine's label-based root
lookup. The boot tools run outside the guest.

```sh
./image/build-image.sh NODE_RELEASE RELEASE_PUBLIC_KEY ORCHESTRATOR_RELEASE
```

Use `FORTIS_KERNEL_ARTIFACTS=dist/kernel/build-a` to reuse a build from the
previous section. The release disk's `/etc/fortis-image` records
`kernel_version`, `kernel_source_sha256` and `kernel_config_sha256`.
The APK package inventory describes the Alpine packages, including the
recovery kernel.

## Boot the release disk in QEMU

The **Build** workflow compares two offline kernel builds and uses the
first one to make the release disk. All six QEMU jobs download that exact
disk and verify its published candidate checksum before booting. A pull
request to `main` and any image publication require all six to pass.

To run the matrix on a local disk, use the same QEMU tools container as CI.
Use the expected version from the verified kernel build and replace
`COMMIT` with the disk's filename suffix.

```sh
boot_tools=$(docker build -q - < image/kernel/Dockerfile.boot)
version=$(cat dist/kernel/build-a/kernel.release)
mkdir -p build-boot
for firmware in bios uefi; do
  for bus in virtio-blk virtio-scsi nvme; do
    docker run --rm --init --network none \
      -v "$PWD:/work:ro" -v "$PWD/build-boot:/reports" -w /work \
      "$boot_tools" ./image/test-boot.sh dist/image/fortis-node-os-x86_64-COMMIT.qcow2 \
      "$version" "$firmware" "$bus" "/reports/$firmware-$bus" || exit 1
  done
done
```

The test uses an independent QCOW2 overlay, a NoCloud seed and a disposable
SSH key. The overlay adds 1 GiB so first boot can grow the root partition
and the controller has room for updates. The test starts the installed
Limine, checks serial output for a kernel panic, and verifies the running
kernel, firmware and root device over SSH.
Tiny Cloud must finish provisioning, the guest nftables rules must be
readable and the controller must report a healthy, serving node. QEMU's
restricted user network permits the local SSH forward. The seed turns off
public TLS acquisition, release lookups and the synchronized-clock
requirement for this isolated test. Serial, SSH and health evidence go in
the report directory. Allow more time with `FORTIS_BOOT_TIMEOUT` when
emulating x86_64 on an ARM host.

| Symptom | What to inspect |
| --- | --- |
| Kconfig changes in `olddefconfig` | Check the toolchain image ID and the diff printed by the builder. Review any capability changes before committing a regenerated config. |
| Limine opens the Alpine entry | Check that the release disk is attached as the boot device and that the FAT partition contains `/limine/limine.conf` and both new boot files. |
| Linux cannot mount root | Read the console for the reported disk device and filesystem. Check the matching module tree and the storage feature included in the initramfs. |
| SSH or NoCloud times out | Check the serial log for root mount, then check the NoCloud seed, DHCP and SSH log. |
| The controller reports setup or fails to serve | Read `health.txt`, `ssh.log` and the orchestrator's guest log. Confirm that the isolated seed's settings were read and the bundled node was installed. |
