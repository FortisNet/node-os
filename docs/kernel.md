# Building and booting the Node OS kernel

The x86_64 release disk boots upstream Linux 6.18.66 with the device support
derived from Alpine's `linux-virt` build. Limine loads one kernel. Linux
finds the GPT root partition, mounts ext4 and starts the system directly.
Container images use their host kernel.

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

[config.x86_64](../image/kernel/config.x86_64) is the complete configuration
after upstream `olddefconfig` with the builder's compiler. The derivation
promotes baseline modules to built-ins, disables `CONFIG_MODULES` and
`CONFIG_BLK_DEV_INITRD` and sets the release suffix to `-fortis`. Disabling
modules and initramfs makes their signing, compression and debug options
unavailable. Three legacy drivers require modules or conflict with the
normal built-in drivers. `ACPI_TINY_POWER_BUTTON` is superseded by the
retained ACPI button driver. `USB_KBD` and `USB_MOUSE` are the legacy
boot-protocol drivers. USB keyboards and mice use the retained USB HID
and generic HID drivers.

The audio-only commit disables `CONFIG_SOUND` and removes the dependent
ALSA, MIDI and audio codec options. Node OS has no audio service and the VM
profiles require no sound device. Kconfig also drops the AC97 bus,
Intel's ACPI audio topology helper and the register-map helper selected by
these drivers. The baseline test checks for additional losses.

[hardware.why](../image/kernel/hardware.why) records the built-in devices
needed across the guest profiles. [required.why](../image/kernel/required.why)
records the files that rely on the host's kernel interfaces. These cover
device discovery and filesystems, OCI isolation and cgroup controls,
gVisor systrap, the firewall and generic userspace tunnelling. [forbidden.why](../image/kernel/forbidden.why)
keeps modules, initramfs, sound and the WireGuard driver disabled. The
historical Alpine baseline remains unchanged. Removing the driver also
drops its Kconfig selections for the Curve25519 library (including the
architecture and generic implementations) and ChaCha20-Poly1305 library.
The FortisWire experiment uses userspace crypto and needs TUN and UDP.
The release keeps IPv4, IPv6, network namespaces, generic UDP tunnel
support and the existing netfilter capabilities. No VPN listener starts.
Run `python3 tools/kernel_config.py` to check the config against those lists.
The offline gate exercises that checker and verifies the baseline hash.
See the [driver removal and FortisWire guest results](fortiswire-kernel-check.md).

## Cloud hardware and evidence

The [provider matrix](../CLOUD_PROVIDERS_REQUIREMENTS.md) records each
target's supported device modes, image format, firmware and provisioning
requirements. Keep the existing options when a device mode or provider
requirement is uncertain. The source-built disk's boot tests cover QEMU
BIOS and UEFI with NoCloud, VirtIO networking and three root controllers.
Real cloud instances, their import paths, Secure Boot, and provider-specific
network and clock devices need their own boot reports.

| Target | Primary sources |
| --- | --- |
| AWS EC2 | [Nitro requirements](https://docs.aws.amazon.com/ec2/latest/instancetypes/ec2-nitro-instances.html), [older EC2 types](https://docs.aws.amazon.com/ec2/latest/instancetypes/pg.html) and [Intel VF](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sriov-networking.html) |
| Azure | [Linux guest preparation](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/create-upload-generic), [accelerated networking](https://learn.microsoft.com/en-us/azure/virtual-network/accelerated-networking-overview), [MANA](https://learn.microsoft.com/en-us/azure/virtual-network/accelerated-networking-mana-overview) and [time sync](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/time-sync) |
| Google Compute Engine | [Custom guest OS requirements](https://docs.cloud.google.com/compute/docs/images/building-custom-os) |
| DigitalOcean | [Custom image requirements](https://docs.digitalocean.com/products/custom-images/details/features/) |
| Hetzner | [Cloud hardware and VirtIO](https://docs.hetzner.com/cloud/technical-details/faq/) |
| OCI | [Image launch options](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/edit-launch-options.htm) and [Linux VirtIO guidance](https://docs.oracle.com/en-us/iaas/Content/Marketplace/build-image.htm) |
| OpenStack | [Image device properties](https://docs.openstack.org/glance/latest/admin/useful-image-properties.html) and [config drives](https://docs.openstack.org/nova/latest/user/metadata.html) |
| Scaleway | [Instance device identification](https://www.scaleway.com/en/docs/instances/reference-content/identify-devices/) |
| Incus | [Instance options](https://linuxcontainers.org/incus/docs/main/reference/instance_options/) and [config disk](https://linuxcontainers.org/incus/docs/main/cloud-init/) |
| NoCloud / QEMU | [QEMU system emulation](https://www.qemu.org/docs/master/system/index.html) and [NoCloud data source](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html) |

## Build inputs

The toolchain uses GCC 13.3 with the x86 cross target and binutils 2.42.
The compiler wrapper keeps native CPU tuning and target
userspace headers out of the configuration probes on both builder
architectures. Compiler capability symbols can differ from Alpine's.

The builder fixes the release timestamp, user and host strings, build
number, locale and debug paths. The GCC latent-entropy plugin uses a
stable compiler seed per C source file. The full built-in driver set
exceeded the 8 GiB Docker build VM while linking DWARF. The release uses
`CONFIG_DEBUG_INFO_NONE`, so it omits DWARF, BTF metadata and their
argument-tracing options. The BPF syscall and cgroup BPF remain enabled
for crun. The build fails if `olddefconfig` changes the checked-in
configuration.

## Build twice in clean trees

Run from the repository root. Docker builds the toolchain separately and
resolves it to a full image ID. Both kernel builds use that same image ID,
fresh source trees and network-disabled containers. Keep the ID with the
result when comparing two builds. The toolchain recipe itself acquires
packages during preparation from the Ubuntu archive snapshot dated
2 December 2026. That snapshot supplies the compiler and binutils used
to build the signed kernel package.

```sh
docker build -t fortis-kernel-toolchain:local - < image/kernel/Dockerfile
toolchain=$(docker image inspect fortis-kernel-toolchain:local --format '{{.Id}}')
./image/kernel/build-kernel.sh "$toolchain" dist/kernel/build-a
./image/kernel/build-kernel.sh "$toolchain" dist/kernel/build-b
cmp dist/kernel/build-a/SHA256SUMS dist/kernel/build-b/SHA256SUMS
cat dist/kernel/build-a/SHA256SUMS
```

The comparison covers the bootable `bzImage`, kernel release and build
provenance. Reproducing the finished QCOW2, including the Alpine filesystem
and signed node release, is a later milestone.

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
Alpine filesystem, the assembler installs Linux in the EFI System
Partition and points Limine at it under both firmware modes. It reads the
root partition UUID from the GPT and writes `root=PARTUUID=… rootfstype=ext4 rootwait`
in the Limine command line and the same PARTUUID in `/etc/fstab`.
The kernel has the storage drivers and ext4 built in. The first-boot root growth
service resolves Linux's root device number through sysfs, extends the GPT
partition and then expands ext4. This lets Tiny Cloud skip its root growth
action, which expects the device name reported after an Alpine initramfs
boot. Limine passes
only the kernel and its command line. Package assembly removes Alpine's
`linux-virt`, `mkinitfs`, `kmod` and their unused dependencies and updater
tools from the x86_64 filesystem. The separate boot-check image still uses
the Alpine kernel. The boot tools run outside the guest.

```sh
./image/build-image.sh NODE_RELEASE RELEASE_PUBLIC_KEY ORCHESTRATOR_RELEASE
```

Use `FORTIS_KERNEL_ARTIFACTS=dist/kernel/build-a` to reuse a build from the
previous section. The release disk's `/etc/fortis-image` records
`kernel_version`, `kernel_source_sha256`, `kernel_config_sha256` and
`kernel_root_partuuid`. The [x86_64 package differences](../image/packages.x86_64.why)
are checked against the installed APK inventory.

## Boot the release disk in QEMU

The **Build** workflow uses a verified Linux kernel to make the release disk.
It checks a cached kernel against the current source, configuration, and
checksums. If there is no valid result for the exact inputs, it compares
the outputs of two independent offline builds. All six QEMU jobs boot the
same disk after verifying its checksum. Image-affecting PRs into `main`
and publication of any disk image require all six checks to pass.
[Release CI and kernel cache](releasing.md#before-merging-a-pull-request)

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
kernel, firmware and root device over SSH. The probe reads the mounted
device's actual GPT partition UUID and compares it with `/proc/cmdline`,
`/etc/fstab` and `/etc/fortis-image`. It checks the embedded kernel
configuration, the absence of `/proc/modules` and the installed Limine
entry and boot files. It also checks that first boot grew the root partition
to fill the larger disk.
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
| Limine cannot start Linux | Check which disk is attached as the boot device and verify `/limine/limine.conf` and `/vmlinuz-fortis` in the EFI System Partition. |
| Linux cannot mount root | Read the console for the reported disk device and filesystem. Compare the command line with the GPT root UUID and check the built-in storage driver, GPT parser and ext4 in the config. |
| SSH or NoCloud times out | Check the serial log for root mount, then check the NoCloud seed, DHCP and SSH log. |
| The controller reports setup or fails to serve | Read `health.txt`, `ssh.log` and the orchestrator's guest log. Confirm that the isolated seed's settings were read and the bundled node was installed. |

## Updating the signed kernel with FortisWire

The kernel compiled for a PR and the kernel installed from the package
snapshot are separate inputs. Updating the driver or configuration alone
can leave a VM booting an older signed kernel. Run the following from the
repository root before submitting a change.

```sh
python3 -B tools/ci_build.py check-kernel-pins
```

The image plan and kernel cache selection run this check too. The
[release receipt](../image/kernel-release.json) records the Linux source,
x86-64 configuration, FortisWire source manifest and commit, APK name and
digest, both x86-64 package locks and all three snapshot configurations.
An input-only change should fail until the matching snapshots are ready.
The receipt is a consistency check. APK signatures, root signatures and
the independently built kernel remain necessary.

### Offline packaging

1. Produce two independent clean builds of the intended kernel. Each
   directory must contain exactly `bzImage`, `kernel.release`,
   `kernel.provenance` and `SHA256SUMS`. Compare the build logs and
   toolchain inputs. The helper rejects identical paths, shared kernel
   files and different manifests. It cannot establish build independence.
2. In the offline Linux signing container mount the repository, both
   builds, the current snapshots by ID and the APK signing key read-only.
   Mount a separate writable output parent. Use two unused IDs. The
   example IDs below are illustrative.
3. Run the [preparation helper](../tools/prepare_kernel_update.py) as
   root in that container. The `out/candidate` directory must be absent.

```sh
python3 -B -m tools.prepare_kernel_update /build/a /build/b /store \
  /signer/apk.pem /out/candidate 2027-01-12.1 2027-01-12.2
```

This is a kernel-only update. It verifies the previous index digests and
signatures, retains the locked userspace and checks vendor digests. It
increments the APK revision for the same Linux version or starts at r0
for a newer version. It stages both architectures, rebuilds the x86-64
indexes and signs the container and VM roots. ARM64 has a container
root only. No signing key goes into the patch or the package store.

### Independent verification and rollout

Use a clean offline verifier without a private key. Run the following
against the staged snapshots before applying the patch.

```sh
python3 -B -m tools.kernel_snapshot /build/b /out/candidate/2027-01-12.1 \
  /out/candidate/2027-01-12.2 /out/verified.patch
cmp /out/candidate/pins.patch /out/verified.patch
git apply --check /out/verified.patch
```

The verifier installs locked packages with APK networking disabled,
checks both kernel APKs for byte equality, verifies signed roots and
compares the embedded kernel in both VM profiles with the independent
build. Review the diff and test boot, network, gateway and rollback
before promotion. After authorized immutable publication, verify the
downloaded copies, apply the reviewed patch and rerun
`check-kernel-pins`. A second verifier pass on the updated checkout should
produce an empty patch. Retain the previous snapshots and revert the
driver, configuration and release pins together if rollback is needed.
These helpers never upload files, change running nodes or create tags.
