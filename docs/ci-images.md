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

## Source build cost

The source workflow bootstraps the separate Fortis musl compiler once on each
native architecture. Each component job imports its own run's compiler artifact
and verifies checksums, Docker ID and platform. Both offline component builds
and the BusyBox package comparison still run. The local helper builds a fresh
compiler when no override is present. After compiler artifacts expire, rerun
the whole workflow. Release toolchain selection is unchanged.

Measure runner minutes and elapsed time separately. The previous seven parallel
compiler builds per architecture become one. Artifact transfers and waiting for
both compiler jobs can affect elapsed time. The orchestrator verification and
static release builds remain on the main image build's critical path.
