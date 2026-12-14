# Node OS kernel size audit · 13 December 2026

**Test XZ compression first.** It offers a measured 6.88 MB payload reduction while retaining all configured devices. Test file servers separately. Keep the existing cloud hardware configuration across all ten targets. No changed kernel has been built or booted in this audit.

## What was measured

| Linux 6.18.66 x86-64 artifact | Bytes |
|---|---:|
| Existing installed bzImage | 26,612,736 |
| Existing gzip stream in the boot image | 26,539,037 |
| Decompressed boot payload, including any appended data | 74,705,592 |
| Same payload compressed by the pinned kernel's x86 XZ wrapper | 19,657,356 |
| Stream savings | 6,881,681 (25.9%) |

The bzImage extracted from the December 3 x86-64 candidate root matches dist/kernel/direct/final-first/bzImage byte for byte. The source and configuration hashes match the recorded provenance. The x86 boot header identifies the stream offset and length. Decompressing the new XZ stream reproduced the original payload exactly. A new boot wrapper, decompressor, size trailer and alignment will affect the final size. This measurement does not imply less resident kernel memory, faster boots or equivalent QCOW2 savings. Measure boot latency on small shared CPUs.

## Configuration experiments

The stock configuration has 2,494 options set to y. The available local qualification container (4c319182b4bd) reproduced the configuration byte for byte with olddefconfig on the pinned Linux 6.18.66 source. The original signing build's toolchain image was unavailable. Each experiment passed tools/kernel_config.py, which checks 53 hardware entries, 45 runtime entries and three exclusions. All eight existing baseline and configuration unit tests passed on the unchanged checkout.

[Compression diff](kernel-diffs/compress.diff) is independent. Switching KERNEL_GZIP to KERNEL_XZ changed only those two settings. The other trials below are cumulative, starting from the stock gzip config. Each diff shows the change from the preceding stage. Counts include dependencies and do not predict bytes saved. Symbols below omit CONFIG_.

| Trial | Additional enabled options lost | Remaining | Decision |
|---|---:|---:|---|
| [File and storage servers](kernel-diffs/server.diff) | 14 | 2,480 | First removal test. Disable NFSD, SMB_SERVER and NVME_TARGET if the node never exports storage. Keep NFS_FS, CIFS and BLK_DEV_NVME. The diff also drops NVME_FABRICS. Preserve it if remote fabrics are required. |
| [Nested virtualization](kernel-diffs/host.diff) | 37 | 2,443 | Conditional. Disable VIRTUALIZATION and its KVM host drivers only on guests that never run nested VMs. KVM_GUEST, the KVM clock and Hyper-V guest services remain enabled. The change also drops MITIGATION_VMSCAPE and guest performance instrumentation. Review this dependency change before adoption. |
| [Additional disk formats](kernel-diffs/fs.diff) | 35 | 2,408 | Conditional on recovery and attached-volume requirements. Disable JFS_FS, GFS2_FS, OCFS2_FS, NILFS2_FS, F2FS_FS, NTFS_FS, NTFS3_FS, EXFAT_FS, EFS_FS, UFS_FS, ROMFS_FS and CRAMFS. Ext4 root, state and sandbox work disks remain supported by configuration. |
| [Broader storage cuts](kernel-diffs/optional.diff) | 76 | 2,332 | Defer. XFS_FS, BTRFS_FS, SQUASHFS, EROFS_FS, NFS_FS, CIFS, CEPH_FS, BLK_DEV_RBD and BLK_DEV_DRBD affect data volumes, remote mounts, recovery or workload images. No evidence establishes they are disposable across deployments. |

The strongest candidate among the removals is server functionality. Node OS has no documented service exporting NFS, SMB or NVMe namespaces. The current sandbox explicitly selects systrap in sandbox/sandbox_manager.cpp. Check local operator use of /dev/kvm separately. The optional trial still has CEPH_LIB, DLM and TARGET_CORE enabled. Do not count their code as removed.

## Compatibility boundary

The [provider matrix](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/CLOUD_PROVIDERS_REQUIREMENTS.md) lists ten targets. The Fortis path in [fortis-provision.cpp](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/image/kernel/fortis-provision.cpp) understands DigitalOcean and NoCloud metadata. The broader matrix includes compatibility and qualification targets. Earlier QEMU and DigitalOcean evidence does not qualify a new build. Container images use their host kernel.

| Target | Keep in the common kernel |
|---|---|
| AWS EC2 | PCI NVMe, ENA, Xen frontends and console, IXGBEVF |
| Azure | Hyper-V VMBus, storage, networking, clock and integration, NVMe, MANA, mlx4/5, optical and UDF |
| Google Compute Engine | VirtIO SCSI and net, NVMe, gVNIC, serial |
| DigitalOcean, Hetzner, Scaleway | VirtIO block, SCSI and net, BIOS and recovery consoles |
| OCI and OpenStack | VirtIO, emulated SATA and NICs, optical and config-drive transports |
| Incus and NoCloud/QEMU | UEFI, VirtIO block, SCSI, net, RNG and console, seed media, BIOS and NVMe for QEMU |

Preserve ACPI, PCI, firmware and GPT support, ext4, VFAT and its character sets, ISO9660, UDF, serial and graphical recovery, HID, entropy, guest clocks and paravirtualization. Keep runtime isolation, cgroups, BPF, seccomp, loop devices, namespaces, nftables, connection tracking and WireGuard. Preserve IKCONFIG_PROC for diagnostics. Modules, initramfs and audio are already disabled.

## Release checks

1. Build the unmodified reference and XZ-only variant with the same release toolchain. Compare bzImage, APK, QCOW2, boot time and memory. Repeat separately for each accepted feature change. Keep the signed recovery image available.
2. Review all effective losses in [the baseline test](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/tests/kernel_baseline_test.py). It requires preservation outside documented exceptions and will reject even the gzip change. Add narrow, reviewed exceptions and positive checks for replacement functionality. Keep the hardware and runtime gates.
3. Boot the packaged disk through Limine with BIOS and UEFI on VirtIO block, VirtIO SCSI and NVMe. Check seed discovery, DHCP, DNS, clock, console, SSH, root growth, state-volume replacement, service health, reboot identity, sandbox jobs, WireGuard and rollback.
4. Repeat on the exact supported cloud families and import paths, including provider-specific NICs, storage, metadata and recovery console. Preserve uncertain drivers until the affected profile has evidence. A successful Kconfig check cannot verify any of these runtime properties.

Local references include [hardware requirements](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/image/kernel/hardware.why), [runtime requirements](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/image/kernel/required.why), [kernel build](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/image/kernel/build-kernel.sh) and [state mount](https://github.com/FortisNet/node-os/blob/b77edb79612221536d971ea7d69d39f5de9b7e6c/image/files/mount-state-volume.sh). Upstream references include the [Linux x86 XZ wrapper](https://github.com/torvalds/linux/blob/v6.18/scripts/xz_wrap.sh) and [KVM host options](https://github.com/torvalds/linux/blob/v6.18/arch/x86/kvm/Kconfig).
