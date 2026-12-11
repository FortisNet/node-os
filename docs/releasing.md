# Builds, releases and downloads

GitHub Actions builds the official Node OS disk image, Docker images and
orchestrator archives from this repository. The images bundle a signed
FortisNet Node release from the separate node repository.
[Build workflow](../.github/workflows/build.yml)

## Three ideas you need

| Idea | What it tells you |
| --- | --- |
| **Hash** | SHA-256 computes a fingerprint from a file's bytes. Compare it with an expected digest from a trusted source to check that you have the expected file. A node manifest records the digest of its executable, and the image pin records the digest of the manifest. |
| **Signature** | A private key signs a specific set of bytes, and anyone with the trusted public key can verify them. FortisNet signs node manifests so the image builder and the host can authenticate the manifest before trusting the executable digest it contains. |
| **Build provenance** | A signed attestation names an artifact by digest and records the repository, source commit and workflow that produced it. Node OS publishes provenance for its own build outputs. Standalone node executables have their own provenance when built by the tagged node workflow. |

## From a change to a download

A change to Node OS, including a new bundled node version, starts as a
pull request. Reviewers can read the proposed change and inspect the CI
run before it merges. A pull request produces CI artifacts. Publishing
comes from a successful `main` build or a version tag that selects a
tested `main` build.

### What runs when

| Event | Verify | Build and test | Published as |
| --- | --- | --- | --- |
| Pull request into `main` | Full Docker gate | Both architectures. Changes that can affect images also build and test them | CI reports |
| Pull request into `develop` | Full Docker gate | Both orchestrator builds, no images | CI reports |
| Push to `main` | Both architectures in parallel | Both architectures, image tests and six disk boots | The rolling pre-release **edge** and the tested artifacts for a stable release |
| Tag `vX.Y.Z` | Verify the tested main run, version, commit and artifact digests | Reuse the exact tested artifacts | Release **vX.Y.Z** |

```mermaid
flowchart LR
    P["Push or pull request"] --> O1["x86-64<br/>verify and build orchestrator"]
    P --> O2["ARM64<br/>verify and build orchestrator"]
    O1 --> I["Images<br/>disk + two containers"]
    O2 --> I
    N["Pinned, signed node release"] --> I
    I --> B["Software list (SBOM)<br/>and vulnerability report"]
    I --> T["Both container tests<br/>and all six disk boots"]
    T --> A["Record artifact IDs and digests<br/>successful main build"]
    A --> E["Publish edge"]
    A --> R["Publish stable from the tested artifacts"]
    S["Signed version tag"] --> R
```

1. **Verify.** `make verify`: Clang and GCC builds, every test with both
   and again under sanitizers, a minute of fuzzing, the Clang Static
   Analyzer, clang-tidy, clang-format, cppcheck and pyflakes.
2. **Orchestrator.** The x86-64 and ARM64 jobs start in parallel. Each runs
   verification once on its native architecture and builds a hardened
   static release using that checkout's passing report. The release
   build checks the compiler settings used for the compiled sources.
3. **Images.** CI downloads the node from the reviewed image pin and
   verifies its signatures and digests. It installs the verified Linux
   kernel in the x86-64 disk image. The disk and both containers use packages from
   the signed APK snapshot. The build records exact package versions
   in an SPDX software bill of materials (SBOM) and reports known
   vulnerabilities. [Kernel build](kernel.md) · [Node release pin](../image/node-release.conf)
4. **Test.** Each container image is started on a runner of its own
   processor family, beside a stand-in certificate authority, and must reach
   "node serving over HTTPS under its system call filter". A second boot for
   each image disables the bundled release and checks that the current signed
   stable node can be downloaded from GitHub. Both retain the same DID after
   restart. The x86-64 disk also boots through Limine in QEMU under BIOS
   and UEFI, each with VirtIO block, VirtIO SCSI and NVMe. The disk tests
   check the mounted root partition, first-boot setup and node health.
5. **Publish.** A successful push to `main` records the immutable artifact
   IDs and SHA-256 digests in `release-inputs.json`. A version tag publishes
   those same artifacts after checking the source commit, version and
   hashes. For a disk image intended for a cloud provider, run the
   [cloud boot check](first-boot.md#checking-a-disk-image-on-a-test-vm) on a
   test VM provisioned from that exact image.

## Before merging a pull request

Open a pull request from a topic branch into protected `main`. A
maintainer other than the author reviews it. Apply the same process to
urgent fixes, documentation, dependency updates, release pins and changes
to CI.

**Node OS CI** is the required check for the Build workflow. It always
requires **Plan** and both **Orchestrator** jobs with verification.
A PR to `main` must include a signed Node pin. A PR that touches runtime
code, packaging, boot scripts, the Node pin, or other paths outside the
documentation and test allowlist also runs **Images**, both container
smoke tests, and all six x86_64 disk boots. The planner compares the
proposed merge with its first parent. A PR targeting `develop` runs the
orchestrator checks. To request image checks on a branch, start
**Actions → Build → Run workflow**. The push to `main` still qualifies
the complete set of images before publication.

The kernel job keys its cache by the pinned Linux source digest, build
configuration and scripts, toolchain recipe and resolved package versions.
On a cache miss it compares two independent offline builds. On a hit it
checks the output digests and the recorded source and configuration before
using the kernel. A failed cache validation triggers a fresh pair of builds.
Only pushes to `main` save verified outputs in the shared cache. The
image jobs and boot tests still run on the assembled release.

CodeQL is reported separately under **Security → Code scanning**.

To reproduce verification locally from the root of the Node OS checkout,
start Docker and run:

```sh
make verify
```

This runs the same verification gate as CI and writes
`build-verify/report.json` and `build-verify/logs/`. In GitHub Actions,
download **verify-report-x86_64** or **verify-report-aarch64** to see
the files for that architecture. To rerun a
single failing stage, for example lint, use `python3 verify.py --stage lint`.
The development guide shows how to build and run a local image. A local
test on one CPU architecture covers only that architecture.
[Local builds and tests](development.md#building-the-images)

If **Verify on this architecture** fails, start with the failed stage in its report. If
**Images** fails with HTTP 404, check the release URL in
`image/node-release.conf` and repin to an existing signed release.
If a **Test container image** job fails, read the container's startup
logs and check node readiness, the test certificate authority and
HTTPS before rerunning it. For **Verify the x86_64 kernel**, compare
the checksums in the run log and look for a change from `olddefconfig`.
For a failed **Boot x86_64 release disk** job, download the
`boot-FIRMWARE-BUS` artifact for the serial, SSH and guest health logs.
Check whether the kernel mounted ext4, then compare the actual root GPT
UUID with the reported command line. The health report also includes the
kernel switches for module and initramfs support. The same six disk jobs must pass before CI publishes images.

## What is published

| Where | What |
| --- | --- |
| [Releases](https://github.com/FortisNet/node-os/releases) | The disk image, both container images as files, the orchestrator alone for each processor family, the package list and the SBOM (`.spdx.json`) of each image, `SHA256SUMS` and its signature |
| `ghcr.io/fortisnet/node-os` | The container images under one name. Docker picks the right processor family. Tags: `edge`, `vX.Y.Z`, `latest` (newest release) and the 12-character commit |

```sh
docker pull ghcr.io/fortisnet/node-os:edge
```

### Release ownership

Publish Node OS images, orchestrator archives, checksums, signatures,
package lists and SBOMs in `FortisNet/node-os`. Use `--repo FortisNet/node-os`
only when the release or asset belongs to Node OS. Node OS uses `edge`
for the rolling release and `vX.Y.Z` tags for numbered releases. The
Build workflow publishes provenance for the release artifacts by digest.

Publish every standalone node release in `FortisNet/node`, including
drafts and commit-addressed builds. A numbered node release uses a bare
tag such as `0.0.2` and holds `fortis-node-x86_64` and
`fortis-node-aarch64`, plus the
`.manifest` and `.manifest.sig` files for each. The `node-channel-stable`
and `node-channel-edge` releases in that repository hold `index-x86_64`,
`index-aarch64`, their `index-v3-ARCH` counterparts and signatures.
[Node release guide](https://github.com/FortisNet/node/blob/main/docs/releasing-node.md#where-releases-belong)

`image/node-release.conf` is an image build input. Its `source` for an
official node release starts with
`https://github.com/FortisNet/node/releases/download/`. Node OS verifies
the downloaded files and can bundle the program inside an OS image.
Standalone node binaries, manifests and indexes belong exclusively in
the node repository's release assets.

Before closing a release task, audit the Node OS repository with an
authenticated GitHub CLI account that can see drafts. The command below
prints any release with a node tag or a standalone node or index asset.
The expected output is empty. A Git tag without a GitHub release does
not appear in this audit.

```sh
gh api --paginate 'repos/FortisNet/node-os/releases?per_page=100' \
  --jq '
    .[] |
    select((.tag_name | test("^node-|^commit-[0-9a-f]{40}$|^[0-9]+[.][0-9]+[.][0-9]+$"))
      or any(.assets[]; .name | test(
        "^fortis-node-(x86_64|aarch64)([.]manifest([.]sig)?)?$|^index-(v3-)?(x86_64|aarch64)([.]sig)?$"
      ))) |
    {tag: .tag_name, draft: .draft, assets: [.assets[].name]}'
```

If a release or asset is misplaced, check image pins and open build
pull requests for references. Verify the signed files at their proper
destination before removing the misplaced copy.
[Safe release cleanup](release-signing.md#7-deleting-old-node-releases-safely)

## Checking a download

Use the checks below to verify the release files and inspect their contents.

**It arrived intact.** Download `SHA256SUMS` from the same release as the
artifact. In the download directory, run the command below and look for
`OK` beside the exact file you plan to use. `--ignore-missing` lets you
check a partial download. Verify the checksum list's signature using
the cosign command below when you also want to authenticate the list.

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

**It was built here, from this source.** GitHub publishes signed build
provenance for the files in `SHA256SUMS` and for the container image
digest. The attestation identifies the repository, commit and workflow.
Replace `COMMIT` with the suffix in
the disk filename, and use the container reference you intend to run.
After verification, compare the reported source revision with the
commit you expect. [GitHub CLI](https://cli.github.com)

```sh
gh attestation verify fortis-node-os-x86_64-COMMIT.qcow2 --repo FortisNet/node-os
gh attestation verify oci://ghcr.io/fortisnet/node-os:edge --repo FortisNet/node-os
```

**The same, without GitHub's tools.** `SHA256SUMS` and the container images
are also signed with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/).
There is no key to keep or to trust: the signature's certificate names the
workflow that made it.

```sh
identity='^https://github.com/FortisNet/node-os/\.github/workflows/build\.yml@refs/(heads/main|tags/v.*)$'
issuer=https://token.actions.githubusercontent.com
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer"
cosign verify ghcr.io/fortisnet/node-os:edge \
  --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer"
```

**What is inside.** `fortis-node-os-ARCH-COMMIT.spdx.json` lists every Alpine
package in the images of that processor family, with its version and
license. The image metadata identifies the FortisNet programs and their
hashes. The x86_64 disk's metadata also records the default kernel release,
source SHA-256, configuration SHA-256 and root PARTUUID. The container SBOM covers the
container's packages. Use the disk metadata when checking the source-built
kernel.

### Checking a running host

Run `cat /etc/fortis-image` on the host to read the image's source commit,
the orchestrator version and hash, the bundled node version and hash,
and the trusted release key fingerprint. Compare the metadata with the
files published for the same image and architecture. To identify the node
currently deployed after any runtime updates, run `fortis status`.
[Reading host status](operating.md#reaching-a-host-and-reading-its-logs)

## Known vulnerabilities

Every build reports the known vulnerabilities in its images, on the run's
summary page. The report does not stop a build: a vulnerability is published
on its own day, not by a commit.

[scan.yml](../.github/workflows/scan.yml) therefore scans the published
`edge` and `latest` images every week. It fails when a package has a high or
critical vulnerability that Alpine has already fixed. The answer is to
prepare a new signed APK snapshot containing the fix, update the snapshot
pin, and build and publish new images. Findings are listed under **Security**, **Code scanning**, together
with those of [CodeQL](../.github/workflows/codeql.yml) and the
[OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/FortisNet/node-os).

For the source-built kernel, follow the upstream stable release and CVE
announcements in the [source manifest](../image/sources.json). Updating
the userspace does not update the packaged kernel. A kernel fix requires
updating the source pin, signing a new snapshot, qualifying the disk and
shipping a new image. The manifest's kernel owner is currently unassigned.

## The node release inside the images

An image carries one release of the FortisNet node and the public key that
node releases must be signed with. Both are pinned in the repository, so
changing either is a reviewed change:

| File | What it is |
| --- | --- |
| `image/release-public.pem` | The public half of the release key, matching `release/release-public.pem` in FortisNet/node. The image build and the installed host use it to verify releases |
| `image/node-release.conf` | Where the node release is, its version, and the SHA-256 of each architecture's manifest |

The node release itself is published in [FortisNet/node Releases](https://github.com/FortisNet/node/releases) with
the exact version as its tag, holding the program, its manifest and the manifest's
signature for each architecture.
[image/fetch-node-release.sh](../image/fetch-node-release.sh) downloads them
and keeps them only when each manifest is the pinned one, is signed by the
key, and names the program that was downloaded. The pin stores a manifest
SHA-256 for each architecture. The tool keeps the existing pin if any
download or verification fails.

The build can produce orchestrator-only artifacts for a checkout without
both files. Pull requests to protected `main` require both files, and changes
that affect images also require the image checks.

### Who signs, and where the key is

Node releases are signed in FortisNet/node by the GitHub Actions workflow
[sign-node-release.yml](https://github.com/FortisNet/node/blob/main/.github/workflows/sign-node-release.yml). The
private half of the release key is the secret `RELEASE_SIGNING_KEY` of the
environment `release-signing`, and that environment requires a reviewer's
approval before any job may use it.

| Protection | What it does |
| --- | --- |
| Approval for every signing | A person sees what is about to be signed (version, program hashes, source commit) and presses Approve. Nothing is signed without that |
| A job that only signs | The job holding the key signs two small text files that an earlier job already checked. It runs no code from the release or the repository |
| The key must match | Signing refuses a key that is not the one of `image/release-public.pem` |
| Never signed twice | Only a draft can be signed. A published node release is never changed |
| A second key, offline | The orchestrator also accepts a recovery key (`FORTIS_NATIVE_RECOVERY_KEY`). Keeping one offline is the way back if this key is ever exposed |

Set the environment's **deployment branches** to `main` only, so the key
cannot be reached from another branch. A host trusts the key in its image
for its whole life: replacing the key means new images.

When something in this chain is lost or broken (a deleted pinned release,
a missing secret, a lost or exposed key), follow
[release-signing.md](release-signing.md).

### Setting up release signing

Configure the `release-signing` environment and its
`RELEASE_SIGNING_KEY` secret in `FortisNet/node` using the existing
offline private key. The public half must match both
`release/release-public.pem` in FortisNet/node and
`image/release-public.pem` in Node OS.
[GitHub setup and fingerprint check](https://github.com/FortisNet/node/blob/main/docs/releasing-node.md#before-the-first-release)

### Putting a node release into the images

```mermaid
flowchart LR
    B["Node release is built<br/>(x86-64 and ARM64)"] --> S["Tag workflow<br/>stages the draft in FortisNet/node"]
    S --> C["Check<br/>hashes, architecture, size"]
    C --> A{"Reviewer approves"}
    A --> G["Sign and publish<br/>release VERSION"]
    G --> P["Node OS pin tool<br/>prepares node-release.conf for review"]
    P --> M["Merge: images are built,<br/>tested and published"]
```

1. Build, sign and publish the node release in FortisNet/node.
   [Node release guide](https://github.com/FortisNet/node/blob/main/docs/releasing-node.md)
2. In the Node OS checkout, start from a topic branch. Confirm the version
   is published in `FortisNet/node`, then prepare the pin with
   `./tools/pin-node-release.sh VERSION`. It verifies the manifests and
   executables for both architectures using the public release key shipped
   in Node OS before writing `image/node-release.conf`.

   ```sh
   gh release view 0.0.1 --repo FortisNet/node
   ./tools/pin-node-release.sh 0.0.1
   git diff -- image/node-release.conf
   ```

3. Commit the pin in the Node OS release PR when cutting a numbered
   release. For an edge-only pin refresh, open a PR for the pin. Review
   the release tag, both manifest hashes and the required host interface. CI
   builds the disk and both container images with that pin, then runs
   the container smoke tests and disk boot checks.
4. Merge after **Node OS CI** passes and a maintainer approves. Images made
   after the merge bundle that node. For already running hosts, updates
   come from the signed channel published separately in `FortisNet/node`.
   [Host update process](releases.md#automatic-updates)

## Making a release

1. If this OS release bundles a new Node version, wait for the published,
   signed Node release first. Put the verified image pin and the unused
   version in [CHANGELOG.md](../CHANGELOG.md), for example
   `## [1.2.3] - YYYY-MM-DD`, in the same pull request. After review and a
   passing **Node OS CI**, merge that PR into `main`.

   For a Node-only rollout to compatible, already-running hosts, publish
   the signed Node stable channel. An OS release is only needed if you
   also want new images or have Node OS changes to ship.
   [Node stable channel](https://github.com/FortisNet/node/blob/main/docs/releasing-node.md#3-promote-the-release-to-the-stable-channel)
2. Wait for the **Build** workflow for the push to `main`. Confirm the
   **Record tested artifacts** step lists the intended version and the
   exact commit SHA. Tag that commit with a configured Git signing key.

   ```sh
   git fetch origin main --tags
   git tag -s v1.2.3 TESTED_COMMIT_SHA -m "FortisNet Node OS v1.2.3"
   git push origin refs/tags/v1.2.3
   ```

3. Open the **Build** workflow run for the tag. It verifies the tag's
   commit is on `main`, finds the successful build of that commit, validates
   the version and digests, then publishes its tested files with signed
   checksums. If a tag job starts before the main build completes, rerun
   the tag job once the main build is green. Use a fresh version for any
   correction to an already published release.
4. Confirm the release is listed in `FortisNet/node-os` and check the
   published files using the verification steps above.

   ```sh
   gh release view v1.2.3 --repo FortisNet/node-os --json tagName,isDraft,assets
   docker pull ghcr.io/fortisnet/node-os:v1.2.3
   ```

Version numbers follow [Semantic Versioning](https://semver.org).
A published OS release keeps the same content for its lifetime.
The rolling `edge` build is refreshed by subsequent merges.
After successful publication of an edge build, Actions retains the
current and previous successful main build's artifacts for up to 14 days
from upload. GitHub Release downloads and the signed `release-inputs.json`
included with them remain available separately.

## How the pipeline is kept safe

- **Actions are pinned to commits**, not to tags that can move.
  [Dependabot](../.github/dependabot.yml) proposes updates as pull requests.
- **Least privilege.** Every job can only read the repository, except the
  publishing job, which may create a release, push to `ghcr.io` and sign
  provenance. Pull requests never reach that job.
- **No long-lived secrets in the build.** The build pipeline uses only the
  token GitHub issues for the run: there is no registry password, and the
  cosign signatures need no key. The one long-lived secret, the node release
  key, is reachable only by the signing workflow, after an approval.
- **The gate has no network.** Tests and analysis run in a container with
  the network switched off.
