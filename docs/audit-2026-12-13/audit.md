# Node OS package audit · 13 December 2026

Start by testing removal of **jansson** on both architectures and **zlib** only in containers built without APK. The VM can save **1.85 MB** in total if operators can also give up three groups of diagnostic and recovery tools. Splitting the ext4 utilities could raise that to **4.37 MB**. Sizes use decimal units and represent installed package bytes. Compressed image savings will differ.

## What can leave each image

| Image | Current packages | After proposed cuts | Bytes saved |
| --- | ---: | ---: | ---: |
| x86-64 Fortis provisioned VM | 53 | 46 | 1,849,616 |
| x86-64 VM without APK | 50 | 43 | 1,849,616 |
| x86-64 container | 30 | 29 | 87,832 |
| ARM64 container | 30 | 29 | 132,944 |
| x86-64 container without APK | 27 | 25 | 196,208 |
| ARM64 container without APK | 27 | 25 | 265,952 |

These figures exclude repackaging. The last two profiles are available on the locally recorded origin/develop commit. The checked-out branch still includes APK in containers. The no-APK VM and container counts already exclude alpine-keys, apk-tools and libapk.

### First changes to test

- **jansson** in all six profiles. The package rationale attributes it to nftables. Neither nft nor libnftables in either reference root requires libjansson. No other retained package declares or links it. Keep JSON support enabled. Verify that the command in orchestrator/firewall.cpp returns valid JSON and the dashboard reports real counters. Exercise WireGuard on both architectures. Recheck after rebuilding nftables since the build environment includes jansson-dev.
- **zlib** only in containers without APK. Its only consumers in the container list are apk-tools and libapk. The VM also has OpenSSH consumers. Apply a container-specific exclusion, since image/packages.no-apk.remove on origin/develop is shared with VMs. Test release extraction, updates and rollback.

### VM policy decisions

| Group | Bytes | Operational cost |
| --- | ---: | --- |
| nvme-cli, libnvme, libnvmemi | 1,472,731 | Lose NVMe diagnostics and device management. The kernel handles NVMe storage. No call to the CLI appeared in the Fortis boot or growth path. Test NVMe boot, disk expansion and state-volume discovery. |
| dosfstools | 166,128 | Lose local FAT formatting and repair. Retain if operators repair the EFI partition in the guest. Verify UEFI boot and rescue procedure. |
| musl-utils, scanelf | 122,925 | Lose getent, getconf, iconv, ldd, ldconfig and scanelf. The packaged ldconfig calls scanelf. Keep musl itself. Check operator scripts and maintenance workflows. |

Prefer a separate rescue environment for omitted tools if operators still need them. Restrict exclusions to Fortis-provisioned images. Compatibility profiles have different dependencies, including alpine-base.

## Larger changes that require engineering

1. **Split e2fsprogs-extra.** In tools/package_userspace.py, separate resize2fs from the remaining utilities. The reference package occupies 2,781,340 bytes, including 260,696 for resize2fs. Up to 2,520,644 bytes could move to recovery media before packaging overhead. Keep resize2fs for image/files/grow-root.sh, mkfs.ext4 for sandbox/sandbox_manager.cpp and e2fsck for recovery. Check the need for debugfs, tune2fs, chattr and other operator commands. Test first boot on an expanded disk, filesystem recovery and sandbox work disks.
2. **Build nftables without interactive line editing.** image/nftables/compile.sh selects readline. Retain JSON and batch operation. A successful rebuild could drop readline on the VM (299 KB). Keep ncurses there for sfdisk. Containers could also drop libncursesw and ncurses-terminfo-base for combined savings of 745 KB on x86-64 or 852 KB on ARM64. Check the new ELF dependencies and run the firewall and tunnel tests.
3. **Evaluate BusyBox mount in containers.** image/files/container-start.sh remounts the cgroup filesystem. If the applet works with the supported Docker permissions and namespace settings, mount, libmount, libblkid and libeconf could save 602 KB or 798 KB. Verify controller delegation and real worker startup. VM disk utilities still need libblkid.
4. **Only for a minimal container without APK**, replacing or retiring BusyBox wget HTTPS support could release ssl_client, libssl3 and libcrypto3, about 6.09 MB on x86-64 or 5.90 MB on ARM64. This changes recovery capabilities. Keep verified HTTPS available and test certificate rejection, bootstrap, update and recovery before considering it. The VM uses libcrypto3 for SSH. Keep the CA bundle.

## Dependencies to retain

- crun needs json-c, libcap2 and libseccomp. The rationale for json-c in image/packages.why omits crun. Removing the NVMe suite leaves this dependency intact.
- Keep sfdisk, partx and their libraries for root growth. Keep busybox-suid while image/prepare-image-root.sh requires bbsuid. Keep doas for VM administration and boot tests.
- Keep nftables and wireguard-tools-wg in standard containers. The helper invokes both, and image/build-image.sh checks for both binaries even when the pilot starts disabled.
- Mbed TLS, ML-DSA and SQIsign are compiled into Fortis programs through the Makefile. Removing runtime APKs does not remove those libraries. The sibling packages service has no external modules in go.mod. Preserve its historical snapshots for reproducible builds.

## Evidence and limits

Reviewed node-os develop b77edb7 and local origin/develop 5f8da84, six commits ahead. Reconstructed direct profiles from image/package-locks, image/packages.container and the removal lists in image/build-image.sh. Both local packages/snapshots/2026-12-03.1 index hashes matched the checked-out pins. The newer branch pins 2026-12-11.1 with a different x86-64 index. Its signed root was not inspected.

Read APK installed metadata and ELF dynamic dependencies from dist/apk-candidates/test-snapshots/{x86_64,aarch64}.rootfs.tar. Active versions matched the standard locks. The reduced BusyBox revision was not measured. The candidate roots are reference builds and were not proven byte-identical to released images. Checked the six proposed sets for missing direct APK or ELF requirements, with none found. Reviewed runtime commands and packaged scripts. Dynamic loading, local operator practices and full release behavior still require testing.

[Package inventory](packages.csv) lists active packages by architecture. The x86-64 consumer column combines VM and container use. A blank means no direct package or ELF consumer was found. Boot scripts, users and Fortis programs may still invoke the tool. “APK only” means present in package-managed profiles.

Before release, regenerate profile inventories from pinned inputs, verify the final binaries, run image/test-boot.sh across BIOS and UEFI with NVMe and both virtio storage types, image/test-vm-replacement.sh for state persistence, and image/test-container.sh on both architectures. Include SSH, firewall counters, WireGuard, signed update and recovery checks. No images were rebuilt, booted, deployed or changed during this audit.
