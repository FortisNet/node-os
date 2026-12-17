# Node OS test images

These are Linux containers for CI hosts. Keep them out of the guest filesystem,
runtime snapshots and release signing environment. Each architecture needs one
archive. The staging helper never publishes or signs anything.

## Local staging

Use a clean checkout, Docker with support for both platforms, Python 3.11+
and zstd. Use a new output directory for each build. The base image is pinned,
but Debian package repositories move. Keep the inventories and pin the resulting
archive hashes rather than assuming a rebuild will produce identical bytes.

```sh
set -eu
amd=$(docker build --platform linux/amd64 -q -f tools/Dockerfile.ci image/libaegis)
arm=$(docker build --platform linux/arm64 -q -f tools/Dockerfile.ci image/libaegis)
python3 tools/stage_ci_images.py dist/ci-staging/candidate "$amd" "$arm"
(cd dist/ci-staging/candidate && shasum -a 256 -c SHA256SUMS)
```

The compiler, disk utilities, QEMU and OVMF share a Debian base. For AEGIS
prepend `/opt/aegis` to PATH and set `CC=musl-gcc` inside the test container.
The normal C++ compiler stays native for host programs. Check both the AEGIS
known-answer test and the resulting library dependencies on each architecture.
For boot qualification use the actual release disk and all six firmware and
storage combinations in the build workflow.

## Trust and rollout

The pin in [ci-images.conf](../tools/ci-images.conf) selects a versioned directory
and the SHA-256 digest of its manifest. The manifest binds the recipe, known-answer
test, CPU architecture, compressed archive, Docker tag and package inventory.
The workflow checks the pin and detached P-256 signature with the repository's
release public key, then checks the archive length and SHA-256 before Docker loads
it. It resolves the signed tag to a local ID and checks the purpose and platform.
Docker stores can report different IDs for the same export. Subsequent jobs use
the local content ID. A bad signature or digest stops the job.

Publish new directories only. Sign the exact manifest bytes offline with
OpenSSL DGST and SHA-256. After verifying both downloads, update the pin in
one commit with its matching recipe and test. Roll back all three together.
A checksum supplied by the download server alone cannot establish trust.

### 2026-12-16.2 qualification

The first staged images needed a Debian security update. The rebuilt exports
passed a Trivy 0.70.0 vulnerability and secret scan using the December 16
19:08 UTC database under the repository's fixed high/critical policy.
Neither export had detected secrets or a finding with a listed fix. Both
still had 187 high and 6 critical package findings without a listed fix.
These include OVMF, OpenSSH, libxml2 and Linux development headers. These
counts describe build hosts, not a scan of the shipped guest. Re-scan before
reuse for a later release. Use disposable runners, trusted inputs and no
external network for guest boot and compilation tests. Never mount signing
keys. The hosted VM boot tests exercise an x86-64 guest only.

Both images compiled static C++23 init and passed ext4, QCOW2, FAT and
AEGIS-128L known-answer tests. The local x86-64 build used emulation on
Apple silicon. Hosted source jobs check native compilation on each architecture.
Both hosts build libaegis for their respective target and bootstrap the native
musl compiler in source checks. The x86-64 image job enables ARM64 emulation
for the library test. It requires the musl dependency and rejects a glibc
dependency. With no host override, the standalone library builder still works.
The signed host supplies the disk tools for signed roots, init compiler and
QEMU/OVMF. Explicit APK-based profiles still need their APK v3 builder.
The separately pinned kernel toolchain and orchestrator gate remain independent.

## Precompiled musl toolchains

The [compiler pin](../tools/compilers.conf) identifies an immutable directory
and a signed manifest for four native Docker archives.

| Use | GCC | Target machines |
|---|---|---|
| Component reproducibility checks | 15.1.0 | x86-64 and ARM64 |
| Hardened release packaging | 15.2.0 | x86-64 and ARM64 |

A source job fetches each signed source compiler once per workflow. GitHub
artifacts distribute the original bytes to the component jobs. Each job
verifies the manifest and archive before loading Docker. Both independent
offline component builds and the BusyBox package comparison still run.
The two native release jobs select their own release compilers after the
[seven-stage gate](development.md). They still build and test the programs
from the exact checkout. No compiler or test host is copied into a guest.

The [offline loader](../tools/compiler_package.py) checks the pinned digest,
signature, role, CPU, compiler target, recipe, source hashes, package inventory
and export size and hash. It probes both compilers in a read-only container
without networking. CI stops on any mismatch. Local builds and dedicated
qualification jobs bootstrap from pinned source by default. The signing key
stays offline and is never passed to a runner or container.

### Refresh and rollback

1. Use [Qualify musl compilers](../.github/workflows/qualify-compilers.yml)
   against the reviewed commit. Check all four jobs, including the static
   C++23, musl, target, compiler version and fortification probes.
2. Verify each Actions artifact digest and its internal checksums. Scan the
   unpacked images, compare inventories, and exercise the native release and
   component builds. Keep any findings and their review tied to this run.
3. Place each image and inventory in a new staging directory as
   `PROFILE-ARCH.tar.zst` and `PROFILE-ARCH.tsv`. Run
   `python3 tools/compiler_package.py DIRECTORY --prepare COMMIT RUN_ID`
   against the qualifying inputs. Sign the manifest with the offline release
   key using SHA-256 and store the detached signature as `manifest.json.sig`.
   Verify each candidate with the public key before publication.
4. Publish the complete directory atomically under a fresh version. Verify
   all public downloads before committing the directory URL and digest.
   Never overwrite an existing version. To roll back, restore the previous
   pin together with its matching compiler recipes and source pins.

Compare elapsed time separately from total job time. Include queue time and
compiler transfer overhead. Measure the source and release workflows against
their own baselines.

### Qualification 2026-12-17.1

[Native run 49941171089](https://github.com/FortisNet/node-os/actions/runs/49941171089)
built the four exports. All four passed the offline probes, export checksums,
signature validation and loader checks. Trivy's December 16, 2026 19:08 UTC
database reported no secrets or findings with listed fixes in the archived
packages. Each toolchain still had 114 high and two critical package findings
without fixes. The critical matches concerned libxml2 and linux-libc-dev.
This scan covers recognized image packages. It does not independently audit
the source-built compiler, certify the shipped guest or predict future
advisories. Recheck against a refreshed database before the next promotion.
