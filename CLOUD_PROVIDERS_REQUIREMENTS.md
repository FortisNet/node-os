# Cloud provider requirements for Node OS

Reviewed 2 December 2026. This matrix covers the x86_64 Node OS VM disk and all
ten targets listed in the [image README](image/README.md). The two container
images use the host's kernel. Arm VM images, bare metal, and confidential VM
profiles need their own qualification.

Use one guest disk layout and one kernel configuration. Make the format,
import metadata, firmware selection and first-boot data fit the target. A
format conversion does not add a driver, change the firmware, satisfy an
importer's OS rules, or supply an SSH key. Provider documentation establishes
the target requirements. A boot report from the Node OS image establishes what
works. The README records earlier emulator coverage and lists DigitalOcean as
pending. This review adds no boot results.

## Provider matrix

Start with the profiles below. Record the exact machine family, firmware,
disk controller and NIC when qualifying a profile. Keep baseline drivers for
unconfirmed device variants until the profiles they serve are known.

| Target | Image import and firmware | Guest devices to retain | Provisioning and qualification |
| --- | --- | --- | --- |
| **AWS EC2** | For an initial Nitro HVM test, evaluate importing the whole raw or VHD disk from S3 as an EBS snapshot and registering an x86_64 AMI with the matching boot mode and ENA enabled. For UEFI verify the fallback EFI binary. The managed VM import workflow lists supported OS versions and documents GRUB. Alpine's own VHD is useful precedent, but confirm that the chosen import path accepts the Node OS disk with Limine. | Nitro uses PCI NVMe for EBS and ENA for networking. Retain Xen block, net and console frontends for older Xen HVM types and keep Intel 82599 VF support while older enhanced networking is in scope. | Boot with IMDSv2 required and confirm key delivery. Capture serial output and verify time sync. Test an older Xen HVM profile separately if it is offered as supported. [Disk import](https://docs.aws.amazon.com/vm-import/latest/userguide/vmimport-import-snapshot.html) · [Managed import preparation](https://docs.aws.amazon.com/vm-import/latest/userguide/prepare-vm-image.html) · [Import limits](https://docs.aws.amazon.com/vm-import/latest/userguide/limitations-image-importing.html) · [AMI boot mode](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/set-ami-boot-mode.html) · [Nitro](https://docs.aws.amazon.com/ec2/latest/instancetypes/ec2-nitro-instances.html) · [Older EC2 types](https://docs.aws.amazon.com/ec2/latest/instancetypes/pg.html) · [Intel VF](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sriov-networking.html) · [IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html) |
| **Microsoft Azure** | Upload a fixed VHD with a virtual size aligned to 1 MiB. Match the declared generation to the boot path. Gen1 uses BIOS, Gen2 uses UEFI. Start with Gen2, SCSI and standard security. Remote NVMe needs a compatible Gen2 size and supported OS image. | Hyper-V VMBus, synthetic SCSI and `hv_netvsc`. Retain PCI NVMe, MANA and the mlx4/mlx5 VF drivers for applicable sizes and accelerated networking. Keep Hyper-V timer and integration services. Preserve UDF and optical-device support for provisioning until the target path is verified. | Confirm that `tiny-cloud` completes Azure provisioning, receives the SSH key and hostname, and brings the VM to a usable state. Check serial output and working time sync. Test remote NVMe and accelerated networking separately before claiming those profiles. [Linux VHD preparation](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/create-upload-generic) · [Accelerated networking](https://learn.microsoft.com/en-us/azure/virtual-network/accelerated-networking-overview) · [MANA](https://learn.microsoft.com/en-us/azure/virtual-network/accelerated-networking-mana-overview) · [Time sync](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/time-sync) |
| **DigitalOcean** | Upload QCOW2 or raw with ext4 support. Custom images must boot via BIOS. Supply an SSH key when creating the Droplet. | Preserve VirtIO PCI, block, SCSI and network support. The custom-image requirements do not identify the exact controller and NIC for every plan. Confirm both from the booted guest before trimming. Keep config-drive readers. | The documented import contract names supported provisioning agents and warns about ConfigDrive precedence over NoCloud. `tiny-cloud` has a DigitalOcean HTTP metadata backend, so test the actual import, DHCP, key installation, and metadata delivery before calling this supported. Confirm console recovery and the public/anchor IP setup where used. [Custom-image features](https://docs.digitalocean.com/products/custom-images/details/features/) · [Limits](https://docs.digitalocean.com/products/custom-images/details/limits/) · [Node OS first boot](docs/first-boot.md) |
| **Google Compute Engine** | For manual boot-disk import, package a whole-GiB-sized `disk.raw` in an old-GNU-format gzip tar archive and upload it to Cloud Storage. Set the guest OS features for the profile, including `UEFI_COMPATIBLE` or `GVNIC` where applicable. Qualify Limine through the selected import path and test Secure Boot separately. | Retain ACPI and 16550 serial. Keep VirtIO SCSI and VirtIO net for applicable older series, and NVMe and gVNIC for applicable newer series. For current VM generations start qualification with an x86_64 NVMe/gVNIC profile. | Verify DHCP, GCE metadata and SSH-key installation. The Google guest environment and OS Login add integration beyond fetching metadata keys. Test the intended login mode explicitly. [Manual import](https://docs.cloud.google.com/compute/docs/import/import-existing-image) · [Custom OS requirements](https://docs.cloud.google.com/compute/docs/images/building-custom-os) · [Image feature flags](https://docs.cloud.google.com/compute/docs/images/create-custom) · [Guest environment](https://docs.cloud.google.com/compute/docs/images/install-guest-environment) · [SSH keys](https://docs.cloud.google.com/compute/docs/connect/add-ssh-keys) |
| **Hetzner Cloud** | Qualify an x86 Cloud server using the documented Rescue environment or a support-mounted custom ISO. These are installation paths to evaluate. Record how the Node OS disk is installed, which firmware the server uses, and how repeat installations will work. | Hetzner documents KVM with VirtIO disk and NIC. Keep both VirtIO block and VirtIO SCSI until the exact boot disk profile is observed. Preserve the serial and VGA console paths until recovery is verified. | Test metadata and key retrieval and confirm the default route on the selected plan. Hetzner documents that a manual ISO install can require explicit gateway setup. Test in a disposable server before relying on DHCP alone. [Cloud hardware FAQ](https://docs.hetzner.com/cloud/technical-details/faq/) · [Custom ISO and Rescue](https://docs.hetzner.com/cloud/servers/faq/) · [ISO networking](https://docs.hetzner.com/cloud/servers/iso-installation-gateway/) |
| **Oracle Cloud Infrastructure** | Import QCOW2 as Linux. Start with a compatible x86 VM shape in paravirtualized mode. Confirm the firmware and boot-volume attachment in the image's launch options. OCI also offers emulation on some shapes, with different devices. | Keep VirtIO PCI, block, SCSI, net and console support until the paravirtualized boot and network attachments are identified on the shape. Keep existing emulated SATA and NIC support while emulated mode is a target. Verify any alternative attachment separately. | Verify DHCP, OCI IMDSv2 SSH keys and user data, console recovery and boot-volume growth. Qualify paravirtualized and emulated modes independently. [BYOI](https://docs.oracle.com/en-us/iaas/Content/Compute/References/bringyourownimage.htm) · [Import](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/custom-images-import.htm) · [Linux VirtIO guidance](https://docs.oracle.com/en-us/iaas/Content/Marketplace/build-image.htm) · [Launch options](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/edit-launch-options.htm) · [IMDSv2](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm) |
| **OpenStack** | Import QCOW2 or raw as supported by the local Glance/Nova deployment. Start with KVM/QEMU. Set or verify `hw_firmware_type`, `hw_disk_bus`, `hw_scsi_model` and `hw_vif_model` where the operator permits them. | The starting profiles are VirtIO block/net and VirtIO SCSI with `sd`. Keep ISO 9660, VFAT and the optical or disk controller for a `config-2` drive. Keep SATA and alternative emulated NICs if the operator exposes them. | Test the Nova metadata service, then test a config-drive-only launch if required by the operator. In the inspected base, the OpenStack backend uses Nova's EC2-compatible HTTP API. Config-drive-only first boot needs its own evidence. Record the cloud, hypervisor and flavor because operators choose the devices. [Glance image properties](https://docs.openstack.org/glance/latest/admin/useful-image-properties.html) · [Nova metadata](https://docs.openstack.org/nova/latest/user/metadata.html) · [Secure Boot](https://docs.openstack.org/nova/latest/admin/secure-boot.html) |
| **Scaleway Instances** | Import QCOW2 through the documented snapshot path in the target availability zone. Start an x86 Instance from the imported snapshot with local boot. Check the selected type's firmware and root-volume options. | Scaleway documents SCSI for Block Storage and VirtIO PCI NICs for VPC Private Networks. Keep VirtIO block, VirtIO SCSI, SCSI disk and VirtIO net. Verify the controller for the imported root volume and the NIC for each network actually used. | Check Scaleway metadata, SSH keys, DHCP and console. Test the user-data format the selected deployment uses and record whether the root is local or Block Storage. [Snapshot import](https://www.scaleway.com/en/docs/instances/how-to/snapshot-import-export-feature/) · [Local boot](https://www.scaleway.com/en/docs/instances/how-to/use-boot-modes/) · [Guest devices](https://www.scaleway.com/en/docs/instances/reference-content/identify-devices/) · [User data](https://www.scaleway.com/en/developers/api/instance/user-data) · [Serial console](https://www.scaleway.com/en/docs/instances/how-to/use-serial-console/) |
| **Incus VM** | Import an Incus VM image with `metadata.yaml` and QCOW2 `rootfs.img`, or use the documented raw VM migration route. Use UEFI and account for Incus enforcing Secure Boot by default. Until the Node OS boot chain is trusted by the guest firmware, the qualification profile uses `security.secureboot=false`. | Keep VirtIO PCI, SCSI, block, net, serial and RNG support. Test the root disk and the seed drive separately. Preserve the transport needed by any guest-agent features you intend to support. | The inspected `tiny-cloud` detects Incus through `/dev/incus/sock`. Do not assume that socket is available on an agentless VM. Attach the Incus config disk or an explicit NoCloud seed and verify detection, SSH and networking in that VM. An Incus system container uses a different boot path. [VM image format](https://linuxcontainers.org/incus/docs/main/reference/image_format/) · [Migration](https://linuxcontainers.org/incus/docs/main/howto/import_machines_to_instances/) · [Instance options](https://linuxcontainers.org/incus/docs/main/reference/instance_options/) · [Config disk](https://linuxcontainers.org/incus/docs/main/cloud-init/) · [Guest API](https://linuxcontainers.org/incus/docs/main/dev-incus/) |
| **NoCloud / QEMU** | Attach the whole QCOW2 or raw disk and a separate seed volume labeled `cidata` or `CIDATA`. Boot the disk through its installed Limine under SeaBIOS and OVMF. | Exercise all six combinations of BIOS/UEFI and VirtIO block, VirtIO SCSI and PCI NVMe boot disks. Use VirtIO net, an emulated 16550 serial port and a seed device readable by the guest. | Supply `meta-data` and `user-data` with a unique instance ID, hostname and a disposable SSH key in a format the installed `tiny-cloud` reads. Check DHCP first. Any static network seed format needs explicit testing against `tiny-cloud`. [NoCloud seed format](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html) · [QEMU NVMe](https://www.qemu.org/docs/master/system/devices/nvme.html) |

The pinned Alpine 3.24.3 x86_64 disk contains `tiny-cloud 3.4.1-r2` and all ten
backends under `/usr/lib/tiny-cloud/cloud/`. The details above that refer to the
inspected base come from those files. Image assembly upgrades userspace
packages, so record the installed version and verify the backend behavior on
the actual candidate. Alpine publishes QCOW2, VHD and compressed raw variants
of its own images. Those variants illustrate the packaging approach.
[Alpine cloud images](https://www.alpinelinux.org/cloud/) ·
[Node OS image assembly](image/build-image.sh)

## Kernel options to preserve

These are starting points for the hardware allowlist. The names below were
checked against `config-6.18.58-0-virt` on the EFI partition of the pinned
x86_64 base. When switching to a kernel with modules disabled, build the
retained drivers and their Kconfig dependencies into the kernel. For direct
root mount, that includes every supported root controller, its bus, the GPT
parser and ext4. Use the root partition's actual GPT `PARTUUID` and allow for
asynchronous discovery of the root disk. Keep the FAT EFI System Partition
and its boot files intact.

| Kernel area | Kconfig starting points | Target or reason |
| --- | --- | --- |
| Platform, disks and root | `CONFIG_ACPI`, `CONFIG_PCI`, `CONFIG_PCI_MSI`, `CONFIG_EFI`, `CONFIG_EFI_STUB`, `CONFIG_EFI_PARTITION`, `CONFIG_EXT4_FS`, `CONFIG_DEVTMPFS`, `CONFIG_DEVTMPFS_MOUNT` | x86 guest discovery, UEFI, GPT, root mount and device nodes. |
| VirtIO | `CONFIG_VIRTIO`, `CONFIG_VIRTIO_PCI`, `CONFIG_VIRTIO_BLK`, `CONFIG_SCSI`, `CONFIG_SCSI_VIRTIO`, `CONFIG_BLK_DEV_SD`, `CONFIG_VIRTIO_NET` | QEMU, Incus, Hetzner, OpenStack, OCI, candidate DigitalOcean devices, plus relevant Google Cloud and Scaleway profiles. |
| PCI NVMe | `CONFIG_BLK_DEV_NVME` | AWS Nitro, newer GCE profiles, Azure remote NVMe where qualified, and the QEMU NVMe test. |
| Provider NICs | `CONFIG_ENA_ETHERNET`, `CONFIG_GVE`, `CONFIG_HYPERV_NET`, `CONFIG_MICROSOFT_MANA`, `CONFIG_MLX4_EN`, `CONFIG_MLX5_CORE`, `CONFIG_MLX5_CORE_EN` | AWS Nitro, Google gVNIC, and Azure synthetic and accelerated networking profiles. |
| Hyper-V platform | `CONFIG_HYPERV`, `CONFIG_HYPERV_VMBUS`, `CONFIG_HYPERV_STORAGE`, `CONFIG_HYPERV_TIMER`, `CONFIG_HYPERV_UTILS` | Azure SCSI boot, device enumeration, clock and integration services. |
| Xen and emulated devices | `CONFIG_XEN`, `CONFIG_XEN_PVHVM`, `CONFIG_XEN_BLKDEV_FRONTEND`, `CONFIG_XEN_NETDEV_FRONTEND`, `CONFIG_HVC_XEN`, `CONFIG_HVC_XEN_FRONTEND`, `CONFIG_IXGBEVF`, `CONFIG_ATA`, `CONFIG_SATA_AHCI`, `CONFIG_ATA_PIIX`, `CONFIG_E1000`, `CONFIG_E1000E` | Retain for older AWS modes or emulated profiles until each target's controller and NIC are known. |
| EFI and seed filesystems | `CONFIG_VFAT_FS`, `CONFIG_NLS_CODEPAGE_437`, `CONFIG_NLS_ISO8859_1`, `CONFIG_ISO9660_FS`, `CONFIG_UDF_FS`, `CONFIG_BLK_DEV_SR` | EFI partition, NoCloud and OpenStack config media, and Azure provisioning media. Preserve the actual seed device's transport too. |
| Consoles, time and entropy | `CONFIG_SERIAL_8250`, `CONFIG_SERIAL_8250_CONSOLE`, `CONFIG_VIRTIO_CONSOLE`, `CONFIG_KVM_GUEST`, `CONFIG_PARAVIRT`, `CONFIG_RTC_DRV_CMOS`, `CONFIG_PTP_1588_CLOCK`, `CONFIG_PTP_1588_CLOCK_KVM`, `CONFIG_HW_RANDOM_VIRTIO` | Preserve console recovery, guest clocks and VirtIO entropy. Keep the baseline recovery console options even when the serial test passes. Verify `chrony` synchronizes through the intended source. [AWS time sources](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-ec2-ntp.html) · [Azure time sources](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/time-sync) |

Kconfig symbols alone establish build-time intent. Capture the running
drivers, device IDs and clock source for each profile before using the matrix
to remove anything. Keep uncertain devices and transports enabled. In
particular, QEMU's NVMe model exercises Linux NVMe, while AWS and Google use
their own platform integrations and NICs.

## Acceptance before trimming

1. **Exercise the packaged disk.** Boot the release QCOW2 without a QEMU
   `-kernel` override. Use a disposable disk overlay, an independent seed
   drive, a bounded timeout and captured serial output. For the six QEMU
   cases, require the expected kernel, the intended root controller and
   partition, working VirtIO networking, a completed bootstrap and a healthy
   node. A panic, missing health result or timeout fails the case.
2. **Check first boot and reboot on each target profile.** Import or install
   the exact candidate, verify the serial or recovery console, network
   addressing and routes, DNS, time sync, seed or metadata discovery,
   key-based SSH, root growth on a larger disk, and a serving node. Then
   reboot and check that the node keeps its identity and that first boot
   does not rerun. Use the [cloud boot check](tools/check-cloud-boot.py) for
   the SSH, HTTPS and reboot-identity checks.
3. **Record the evidence.** Save the release commit and disk hash, conversion
   format, provider and region, machine family or flavor, firmware and
   security mode, kernel version, metadata mode, storage and NIC driver names,
   and the observed result. Mark a profile as validated only after its
   boot report has been reviewed. Keep test keys and instance-specific
   identifiers out of the repository.
4. **Review removals against every affected profile.** Document why a driver
   is unnecessary or which tested path replaces it. Repeat affected boots
   after removal. The emulator matrix covers its virtual hardware and NoCloud
   path. Provider-only drivers, importers and provisioning require their own
   evidence.
