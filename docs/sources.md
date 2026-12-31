# Pinned upstream sources

[image/sources.json](../image/sources.json) records the external components used
by Node OS. The x86-64 disk uses a source-built kernel from the signed package
snapshot. The image builder installs a fresh root for all profiles. See
[qualify the source-built runtime](#qualify-the-source-built-runtime) for
the VM and container candidates that replace the inherited packages.

| Field | Purpose |
| --- | --- |
| `name`, `version` | Component name used by the fetcher and upstream release version. |
| `url`, `sha256` | HTTPS archive URL and the SHA-256 of that exact downloaded file. |
| `license` | Upstream license or license expression for the component. |
| `releasesUrl`, `securityUrl` | Upstream release and security information. Watch the upstream announcements and release notes where the project uses those for fixes. |
| `owner` | Person responsible for reviewing updates. Every entry starts as `unassigned` until the maintainer assigns someone. |
| `status` | An entry marked `planned` documents a candidate release. A `null` checksum means it has yet to be authenticated. The fetcher refuses planned entries. Remove `status` only when the pin is complete. |

The `references` map points to [the gVisor runtime pin](../sandbox/gvisor_runtime.json)
and [the Mbed TLS fetch entry point](../tools/fetch-mbedtls.sh). The catalog
pins the Mbed TLS archive. gVisor's separate runtime manifest pins the
prebuilt sandbox runtime.

## Fetching a pinned archive

Run the following from the repository root with Python 3.

```sh
python3 tools/fetch_sources.py linux
```

The command prints the absolute cache path. Linux 6.18.66 is cached as
`.deps/linux-6.18.66.tar.xz`. The tool checks an existing archive before
using it and preserves it if the hash differs so the operator can
investigate. Move a confirmed corrupt cache file aside before fetching again.
The tool stages a new download beside its destination, verifies it and then
makes the complete file available. A failed or interrupted transfer handled
by the process leaves no partial file. Redirects must use HTTPS. The
[offline tests](../tests/sources_test.py) substitute a local download and
check these rules. Upstream authentication occurs when making the pin.
Subsequent downloads are checked against that authenticated digest.

Hosted builds set `FORTIS_SOURCE_ARCHIVE_MIRROR` to
`https://packages.fortisnet.io/node-os/sources/`. FortisNet Packages stores
the original upstream archives by SHA-256 alongside the published signed
runtime snapshots. The fetcher checks mirrored and upstream downloads
against the same repository pin. The mirror is the first network source
when configured. Without it, fetch directly from the recorded upstream URL.

Stage a verified archive on FortisNet Packages before using the new pin in
hosted builds. See the [archive staging procedure](https://github.com/FortisNet/packages#mirror-pinned-upstream-archives).

## Updating a pin

1. Read the release notes and security information. Check the planned target
   version against the build and runtime requirements. For Linux, read the
   pinned Alpine base's `/boot/config-*` from the EFI System Partition and
   choose the latest release of that same longterm series.
2. Download the upstream signed checksum file and verify it with the
   upstream's authenticated public key. Compare the full signer fingerprint
   with the trusted upstream key. Read the hash for the exact archive from
   the verified contents. Where upstream also provides a maintainer's
   release signature, verify it over the bytes upstream specifies. Stop
   and report if the required signed evidence cannot be confirmed.
3. Update the version, URL and lowercase SHA-256 in the manifest. Record in
   the review where the hash came from, what was signed and which public
   key verified it. Confirm that the license and monitoring references
   still apply.
4. Fetch the archive with the command above. Run
   `python3 tests/sources_test.py` and the [offline gate](development.md#building-and-testing).
   When a component is part of the image build, run its repeatability and
   image tests as well.

Before taking a component over from Alpine, name an owner to follow its
release and security announcements, check which shipped versions are
affected, and prepare and verify a pin update and image rebuild when a fix
is available. Alpine package scanning continues to cover the packages it
tracks today. Assigning owners and patch turnaround for source-built
components is part of releasing them. [Release and scan process](releasing.md#known-vulnerabilities)

## Linux 6.18.66 provenance

The pinned Alpine disk carries `6.18.58-0-virt`. On 2 December 2026, kernel.org
listed Linux 6.18.66 as the latest release of the 6.18 longterm series.
The SHA-256 in the manifest came from kernel.org's verified
[`sha256sums.asc`](https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc).
The checksum signer was the kernel.org autosigner with fingerprint
`B8868C80BA62A1FFFAF5FDA9632D3A06589DA6B1`. The release signature
[`linux-6.18.66.tar.sign`](https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.66.tar.sign)
was verified separately over the decompressed tar stream with Greg
Kroah-Hartman's key, fingerprint
`647F28654894E3BD457199BE38DBBDC86092693E`. Both public keys came from the
kernel.org Web Key Directory. [Kernel release list](https://www.kernel.org/) ·
[Kernel.org signature instructions](https://www.kernel.org/signature.html)

## Phase 3 userspace candidates

Build a candidate twice for one architecture. The check compares each
artifact's SHA-256 across fresh source trees using the same toolchain image
ID. The Debian-based builder bootstraps GCC, binutils and musl from pinned
upstream sources. Each component build verifies its inputs and runs offline.

```sh
./image/check-source.sh musl linux/amd64 dist/source-check/musl-x86_64
./image/check-source.sh busybox linux/arm64 dist/source-check/busybox-aarch64
```

The candidate matrix runs independently of release publication. It builds
every recipe for both architectures and checks the resulting manifests.
Limine builds the x86 BIOS and UEFI payloads on either host architecture.
[Source builds workflow](../.github/workflows/source-builds.yml)

The release installer uses the signed snapshot pinned in the repository.
The source-built closure can be staged separately to qualify both container
architectures and the x86-64 VM before signing a production snapshot.

### musl 1.2.6

The upstream detached signature verified over the release archive with
fingerprint `836489290BB6B70F99FFDA0556BCDB593020450F`. The checked-in
patch series carries forward the security and compatibility fixes from the
Alpine musl 1.2.6-r3 recipe. The candidate uses `--prefix=/usr`
for the existing development layout and `--syslibdir=/lib` for the
existing ELF interpreter path. It retains the architecture-specific
Alpine library name so the currently installed programs can load it.
The build runs an existing dynamic executable through the staged loader
and checks the shared library name.
[Upstream release](https://www.openwall.com/lists/musl/2026/03/20/1) ·
[Alpine musl recipe](https://github.com/alpinelinux/aports/blob/b52cea3aa8201f39769a614bd1a3d422eafc8a1c/main/musl/APKBUILD)

### BusyBox 1.37.0

The upstream detached signature verified with Denis Vlasenko's fingerprint
`C9E9416F76E610DBD09D040F47B70C55ACC9965B`. Fortis keeps the audited
compatibility patches and baseline applet configuration in the repository.
The build applies the CVE-2025-60876 backport from Buildroot and links the
helpers against the source-built musl and OpenSSL libraries.
It stages the main binary, `bbsuid` and `ssl_client` for later packaging.
Shell execution and expected boot and provisioning applets are checked in
the offline build.
[Upstream archive and signature](https://busybox.net/downloads/) ·
[Alpine BusyBox recipe](https://github.com/alpinelinux/aports/blob/b52cea3aa8201f39769a614bd1a3d422eafc8a1c/main/busybox/APKBUILD) ·
[Buildroot backport](https://lists.busybox.net/pipermail/buildroot/2026-February/797350.html)

### crun 1.31

The detached archive and checksum signatures verified with fingerprint
`C2428CD75720FACDCF76B6EA17DE5ECB75A1100E`. The host runs the CLI under
OpenRC, uses the cgroup filesystem directly and needs OCI capability
handling, seccomp and cgroup device BPF. The build omits systemd and CRIU,
links the internal libcrun into the CLI and uses the upstream embedded
BLAKE3 source. The CLI's sealed-memfd re-execution remains enabled.
[Signed release](https://github.com/containers/crun/releases/tag/1.31)

### nftables and its libraries

The `nftables` 1.1.6 and `libnftnl` 1.3.1 archives verified with the
Netfilter Core Team fingerprint `8C5F7146A1757A65E2422A94D70D1A666ACF2B21`.
For `libmnl` 1.0.5, the signature was made in April 2022 while the
previous Netfilter key `37D964ACC04981C75500FB9BD55D978A8A1420E4` was valid.
The publisher later marked that key superseded. The signed archive also
matches the SHA-256 still published on Netfilter's release page.
The recipe builds `libmnl` and `libnftnl` as shared libraries before linking
the nft CLI. It preserves JSON output, readline and full GMP arithmetic.
[Netfilter signing keys](https://www.netfilter.org/about.html#gpg) ·
[libmnl release checksums](https://www.netfilter.org/projects/libmnl/downloads.html)

### e2fsprogs

e2fsprogs 1.47.4 verified over the decompressed archive with signing subkey
`2B69B954DBFE0879288137C9F2F95956950D81A3`, under primary fingerprint
`3AB057B7E78D945C8C5591FBD36F769BC11804F0`. It keeps the shared ext4
libraries and uses the existing util-linux UUID and block support. The
smoke test creates and checks a disposable ext4 filesystem.
[e2fsprogs archive and signature](https://www.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v1.47.4/)

### OpenSSH and Limine

The OpenSSH 10.3p1 archive verified with the OpenSSH release key
`7168B983815A5EEF59A4ADFD2A3F414E736060BA`. Fortis keeps the previous
security and compatibility patches in the repository. The build
uses the image's existing configuration and helper paths, with PAM and
Kerberos omitted for the VM's public-key login path. Host key creation
remains a first-boot operation.

Limine 12.11.3 verified with `05D29860D0A0668AAEFB9D691F3C021BECA23821`.
It builds the native install utility and the BIOS and UEFI x86_64 disk
payloads required for the release QCOW2. Both firmware paths can be tested
by the existing QEMU matrix.
[OpenSSH release key](https://www.openssh.org/portable.html) ·
[Signed Limine release](https://github.com/Limine-Bootloader/Limine/releases/tag/v12.11.3)

### Signed APK repository

The planned release repository uses a versioned static HTTPS endpoint. Each
snapshot contains separate `x86_64/` and `aarch64/` directories with signed
`Packages.adb` indexes and signed APK files. The maintainer holds the dedicated
APK signing key offline. The installer receives the
[APK public key](../image/apk-repository-public.pem). Its SHA-256 fingerprint
over the DER public key is `d9d25f2a8c2bb1a92f606172a8b5e8053568a36c15f685f6f91e4d5b9348ae1b`.
The existing Fortis node release key continues to authenticate node release
manifests.

Use `https://packages.fortisnet.io/node-os/snapshots/<YYYY-MM-DD>.<revision>/` as the
repository base URL. Take the publication date in UTC using the
[RFC 3339 full-date format](https://www.rfc-editor.org/rfc/rfc3339.html#section-5.6).
Start the revision at `1` each day and increment it for each additional
snapshot published that day. For example, snapshot `2026-12-03.1` has indexes
at `/node-os/snapshots/2026-12-03.1/x86_64/Packages.adb` and
`/node-os/snapshots/2026-12-03.1/aarch64/Packages.adb`, following the
[APK v3 repository layout](https://github.com/alpinelinux/apk-tools/blob/master/doc/apk-repositories.5.scd).
A release build pins the full snapshot URL. Keep published snapshots
immutable and available for as long as their images must be rebuildable.
The snapshot identifier is independent of the Node OS release version.

From the repository root, stage one architecture with
`python3 -m tools.stage_apk_snapshot URL ARCH LOCK_TSV INDEX_SHA256 OUTPUT`.
Supply the SHA-256 of the signed index from the release pins. The tool checks
that digest before downloading the packages named by the lock. It connects
directly to the configured HTTPS endpoint and rejects redirects. The
installer then authenticates the index and packages offline. Use a new
output directory under an existing parent for each staging run.

[The offline root installer](../image/install-signed-root.sh) takes the
locally staged snapshot, APK public key, target architecture, package lock,
and an empty target directory. The lock contains one package name and exact
version per tab-separated line, including all transitive dependencies. Run the
installer as root with APK tools v3 in a Docker container with networking
disabled. Mount the snapshot, public key and lock read-only, and use a
disposable target directory. Discard the target on failure since APK can
write files before reporting an error. When installation succeeds, the
installed inventory must match the lock exactly. Package scripts are disabled.

Run `python3 tests/signed_apk_repository_test.py` to exercise both target
architectures with disposable signing keys. Docker can fetch the pinned tools
image on first use. The container itself runs without network access. Run
`python3 tests/stage_apk_snapshot_test.py` to check the transport against a
local HTTPS server.

[The x86_64 kernel package recipe](../image/kernel/package-kernel.sh) takes
the verified kernel build output, an APK revision number, and an existing
output directory. It checks the kernel artifact hashes and packages the
image, release string, provenance, and checksums under
`/usr/lib/fortis/kernel`. Run it with APK tools v3 and networking disabled.
For offline signing, the maintainer supplies the dedicated key as the fourth
argument. The recipe prints the package name and version as one lock row.

The current x86_64 lock requires `fortis-linux 6.18.66-r2`. Include
`tools/ci_build.py`, `image/kernel/config.x86_64` and the pinned `image/kernel/fortiswire/` directory in the checksummed
offline bundle alongside the snapshot tools and the four verified kernel
artifacts in `inputs/x86_64/linux`. The snapshot builder checks provenance
and derives the APK revision from the lock before signing. The older r0 package contains the retired driver. Build
and sign a new snapshot, then update the snapshot URL and index hashes
before releasing a VM. The aarch64 container uses its host kernel.

[The BusyBox package recipe](../image/busybox/package-busybox.sh) produces
`busybox`, `busybox-binsh`, `busybox-suid`, `busybox-openrc`,
`busybox-mdev-openrc`, and `ssl_client` from the verified BusyBox build and
the checked-in Fortis recipe. Run it with APK tools v3 in a container with
networking disabled. The new standard and reduced recipes emit revisions
`1.37.0_p1-r102` and `1.37.0_p1-r103`. The packager can still read archived
artifacts from the older pinned aports recipe. The output
includes the package lock rows and a list of BusyBox applet paths for root
assembly. Root assembly must create those applet links after installing the
full package set and preserve paths already owned by another package.

[The userspace packager](../tools/package_userspace.py) reads the verified
source artifacts for musl, crun, Netfilter, e2fsprogs, OpenSSH,
and Limine. It checks source provenance against `image/sources.json`,
selects runtime files, and derives shared-library requirements and provides
from ELF metadata. Runtime package revisions start at `r100`. The OpenSSL security backport uses `r101`. The existing OpenRC integration and other inherited runtime files
are pinned separately.

The [architecture locks](../image/package-locks) list the exact packages
installed in each candidate. The vendor locks record the original package
URLs and SHA-256 digests. `python3 -m tools.fetch_apk_inputs ARCH OUTPUT`
fetches those bytes for preparation. `python3 -m tools.build_apk_snapshot`
checks the vendor signatures and signs the rebuilt packages and repository
index in the offline signing environment. The [signing runner](../tools/sign-apk-snapshot.sh) verifies the prepared bundle, checks that the
maintainer's key matches the pinned public key, and runs a package-only
offline installation for each architecture before exposing the snapshot.

[Candidate assembly](../image/assemble-snapshot-candidate.sh) installs the
snapshot without network access and uses a verified Node OS image seed to
supply the existing first-boot configuration. The x86_64 disk uses the
packaged kernel and Limine firmware. The aarch64 container lock omits those
boot packages. [The release build](../image/build-image.sh) pins the published
snapshot and both index digests in [`image/apk-snapshot.conf`](../image/apk-snapshot.conf).
It stages every locked APK over HTTPS and verifies the index, package
signatures and inventory with network access disabled. The two vendor public
keys are scoped to verifying the inherited APKs listed by the Fortis-signed
index. CI compares the packaged kernel with an independent build from the
same pin before installing it on the disk.


## Qualify the source-built runtime

Run `tools/build-runtime-candidates.sh ARCH NEW_OUTPUT_DIRECTORY` on a Linux
runner of the matching architecture. For a Docker Desktop build the AMD64
compiler bootstrap runs under emulation. The runner needs enough space for
the GCC sources and temporary compiler objects.

Use `tools.stage_runtime_snapshot` inside the APK v3 disk tools image with
networking disabled. Pass the previously staged pinned snapshot, the new
source output, `aarch64` or `x86_64`, a signing key and its public key, and a
new output directory. Use a local fixture key for QA. The signed repository
contains the selected packages only. The x86-64 snapshot also contains the
verified Fortis Linux package and the separate reduced BusyBox lock.

```sh
python3 -m tools.stage_runtime_snapshot BASE BUILD_ARCHIVES aarch64 KEY PUBLIC_KEY OUTPUT
FORTIS_VM_NO_APK=1 FORTIS_RUNTIME_ARCH=aarch64 FORTIS_RUNTIME_SNAPSHOT=OUTPUT \
  ./image/build-image.sh NODE_RELEASE NODE_PUBLIC_KEY ORCHESTRATOR_RELEASE
```

On x86-64, set `FORTIS_VM_BUSYBOX=1` to exercise the reduced profile. The
local candidate profile uses its signed index and rejects package rows
matching inherited vendor versions. The image metadata marks these builds
as modified. Verify the resulting inventory and use each architecture's
candidate for HTTPS, VM boot, and state-volume rollback tests. Production
promotion requires the project APK signing key and new snapshot pins. On the
offline signing host, run `tools/sign-runtime-snapshot.sh BASE SOURCE_ARTIFACTS
APK_KEY OUTPUT`. The source artifact directory has `x86_64/` and
`aarch64/` inputs. The signer verifies both locks with fresh offline roots
and writes `INDEX_SHA256SUMS` for the cutover. The signed Node release stays
independent of the OS snapshot.


### Signed runtime root archives

The `single-disk`, `no-apk` and `no-apk-busybox` image builds use the archives
pinned in [`image/runtime-rootfs.conf`](../image/runtime-rootfs.conf). The
build verifies the SHA-256 and detached Fortis signature before extraction
and checks the extracted package inventory against the [runtime locks](../image/package-locks/runtime).
The assembly Dockerfile needs no APK executable.

On the offline signing host, run
[`image/sign-runtime-roots.sh`](../image/sign-runtime-roots.sh) inside the
Linux APK verifier with the signed snapshot, APK private key, and an empty
output directory. It assembles the two container roots and the two x86-64
VM roots, preserves Linux file metadata, and signs each archive with the
Fortis snapshot key. Publish the archives and signatures alongside the
indexes and packages under a new immutable FortisNet/packages snapshot ID.
Record their SHA-256 digests in the runtime root pin. The signer uses APK to
prepare and audit the package roots. APK remains available for historical
image rebuilds and package snapshot production.

### Cut over to a signed source-only snapshot

1. Compare the generated architecture locks and inventories to the QA artifacts.
   Verify the same signed snapshot on native ARM64 and AMD64 runners and on the
   exact x86-64 VM image. The six firmware and storage combinations, rollback
   after writes, and the target provider's recovery checks must all pass.
2. Use the signed output's architecture repositories and index hashes when
   staging the OS snapshot under the package service. The repositories contain
   built APKs and their indexes. The source and compatibility recipes stay in
   Node OS.
3. Pin the published snapshot's URL and index hashes in
   `image/apk-runtime-snapshot.conf`. Copy the architecture locks and reduced
   BusyBox lock into `image/package-locks/runtime/`. Pin the corresponding
   signed root archives. Qualify both the `single-disk` default and the
   detached-state `no-apk-busybox` profile before replacing a state-volume VM.
4. Run the hosted image gate without publishing and verify its SBOM, package
   origin report, and signed checksum and provenance outputs. Keep the
   previously qualified VM image for whole-image rollback with the same state
   volume.
