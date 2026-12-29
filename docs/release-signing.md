# Release signing: how it works, and what to do when it breaks

This document is for the people and the AI agents who look after the
release pipeline of Node OS. It explains:

- which keys sign what, and what each host trusts
- every step from a node build to an image, and what each step checks
- what to do when something is lost: a signed release, the signing key,
  the secret, the approval, or the pin
- what was found out while recovering from a deleted node release
  (November 2026)

The release guide covers the Node OS build and publication pipeline.
[Builds, releases and downloads](releasing.md)

If you are an AI agent, read [the rules](#1-rules-that-never-bend) first and
[the checklist for agents](#11-checklist-for-an-ai-agent) last. Everything in
between is the explanation those two rely on.

---

## 1. Rules that never bend

These hold in every situation below. If a fix seems to need you to break
one, stop and ask the maintainer.

**Verify the repository before publishing.** All standalone node releases,
drafts, commit builds and signed channel indexes go to `FortisNet/node`.
`FortisNet/node-os` publishes Node OS artifacts. Use an explicit
`--repo` argument and confirm the destination before you create a draft
or upload assets. [Release ownership and audit](releasing.md#release-ownership)

1. **Always verify signatures on the official release path.** The image
   builders, GitHub signing workflow, release store and ordinary installs
   require valid signatures. A missing signature should fail the build or
   install. The explicit [unsigned local debug command](releases.md#install-an-unsigned-local-debug-build)
   is reserved for opted-in test hosts and records the deployment as
   unsigned.
2. **The real release key is never on a laptop, a server or in a chat.** It
   exists only as the GitHub secret `RELEASE_SIGNING_KEY` of the environment
   `release-signing`, plus the offline copy the maintainer keeps. Nobody
   signs a real release by hand. Real signatures come only from the
   **Sign node release** workflow after a person approves the run. The
   **Publish signed node channel** workflow uses the same approval for
   channel indexes. In this repository, **Sign FortisWire gateway** signs
   the gateway package for the disk image with the same key, from this
   repository's own `release-signing` environment and approval.
3. **A throwaway test key never enters a repository.** Make it in a scratch
   folder, use it only for images that stay on your own computer, and
   delete it afterwards. An image built with a test key trusts the test key
   for its whole life, so never publish one.
4. **A published node release is never replaced.** If one is wrong, build
   the next version. The workflow refuses to sign anything that is not a
   draft, and `submit-node-release.sh` refuses to replace an existing release.
5. **Don't delete the pinned node release.** Delete an old node release
   only after a newer one is pinned on `main` and every open pull request
   has been updated ([section 7](#7-deleting-old-node-releases-safely)).
6. **The repository is public.** Never commit or paste private keys, test
   hosts' addresses, tokens or personal details. Changes go in by pull
   request. Merge only when the maintainer asks.

---

## 2. The pieces

### 2.1 Two kinds of release, signed in two different ways

| What | Built where | Signed by | Signature checked by |
| --- | --- | --- | --- |
| **Node release**: the program `fortis-node` for x86-64 and ARM64 | [FortisNet/node](https://github.com/FortisNet/node), `make native-release VERSION=...` | The **release key** in GitHub Actions (`sign-node-release.yml`), after approval | `fetch-node-release.sh` and `build-image.sh` when images are built, then the orchestrator on every host before installing anything |
| **Node OS release**: `native-controller`, `fortis-sandbox` and `fortis-keyd`, each with a `*.manifest` | This repository, `make release VERSION=...` | [`sign-release.sh`](../sign-release.sh), by hand, on a trusted signing machine | Nothing checks these signatures yet. Images get the orchestrator from the same pipeline run that builds them. Build provenance (`gh attestation verify`) and cosign cover the published files |

| **FortisWire gateway**: `fortiswired` for the x86-64 disk image | This repository, from a commit on [FortisNet/fortiswire](https://github.com/FortisNet/fortiswire) `main` | The **release key** in GitHub Actions ([`sign-fortiswire-gateway.yml`](../.github/workflows/sign-fortiswire-gateway.yml)), after approval | `fetch-fortiswire-gateway.sh` and `build-image.sh` when the disk is built |

Most of this document is about the **node release**, because a host's
trust depends on it.

### 2.2 The keys

| Key | Kind | Where the private half is | Where the public half is |
| --- | --- | --- | --- |
| Release key | ECDSA P-256 (`prime256v1`), SHA-256 signatures made with `openssl dgst -sha256 -sign` | GitHub secret `RELEASE_SIGNING_KEY` in the environment `release-signing` of FortisNet/node, plus the maintainer's offline copy | [`image/release-public.pem`](../image/release-public.pem) in the repository. Each image copies it to `/usr/share/fortis/release-public.pem` |
| Recovery key (optional) | Same kind | Offline only, if it was ever made | `/usr/share/fortis/recovery-public.pem` on a host, **but no image installs this file today** (see 2.4) |
| Pipeline signatures (cosign, attestations) | Keyless (Sigstore, GitHub OIDC) | None to lose | Checked with `cosign` or `gh attestation verify` |

The cosign and attestation signatures in `build.yml` need no secret, so
they can't be lost. Only the release key can.

### 2.3 The files that decide what an image carries

| File | Role |
| --- | --- |
| [`image/release-public.pem`](../image/release-public.pem) | The one key the images trust for node releases. `sign-node-release.yml` refuses to sign with a secret whose public half differs from this file |
| [`image/node-release.conf`](../image/node-release.conf) | The pin: `source` (download URL of the GitHub release), `version`, and the SHA-256 of each architecture's manifest. Prepared by `tools/pin-node-release.sh`, and changed only by pull request |
| [`image/fetch-node-release.sh`](../image/fetch-node-release.sh) | Downloads six files: `fortis-node-ARCH`, `.manifest` and `.manifest.sig` for both architectures. It keeps them only if each manifest has the pinned hash, carries a valid signature from `release-public.pem`, and names the program that was downloaded. The download location itself is not trusted |
| [`image/build-image.sh`](../image/build-image.sh) | Checks the node release signature again against the key it is given, checks architectures, and bakes the key and the release into the image |
| [`sign-node-release.yml`](https://github.com/FortisNet/node/blob/main/.github/workflows/sign-node-release.yml) | The only place a real node release is signed |
| [`publish-node-channel.yml`](https://github.com/FortisNet/node/blob/main/.github/workflows/publish-node-channel.yml) | Signs the indexes Node OS uses to discover updates |
| [`scripts/submit-node-release.sh`](https://github.com/FortisNet/node/blob/main/scripts/submit-node-release.sh) | Uploads an unsigned build as a draft release and starts the workflow. It needs no key |
| [`.github/workflows/build.yml`](../.github/workflows/build.yml) | Builds and tests everything on each pull request into `main` and on `main`. A pull request into `develop` gets the gate and the orchestrator builds, without images. It builds images only when both `node-release.conf` and `release-public.pem` exist (the "images" decision, near line 47) |

### 2.4 What a host trusts, and for how long

- When a host starts for the first time,
  [`first_boot.cpp`](../orchestrator/first_boot.cpp) writes
  `FORTIS_NATIVE_PUBLIC_KEY=/usr/share/fortis/release-public.pem` into the
  host's settings. If `/usr/share/fortis/recovery-public.pem` exists, it
  also writes `FORTIS_NATIVE_RECOVERY_KEY`.
- Before installing a node release or accepting a release list, the
  orchestrator calls `Signed()` in
  [`native_update.cpp`](../orchestrator/native_update.cpp). It accepts a
  signature from the release key, or from the recovery key if one is set.
  Nothing else is accepted.
- **There is no command to change these keys on a running host.** The key
  comes from the image and stays for the host's whole life.
- **No image ships a recovery key today.** `build-image.sh` installs only
  `release-public.pem`. The recovery-key code in the orchestrator is ready,
  but until an image carries `recovery-public.pem`, hosts trust exactly one
  key. [Section 6.6](#66-setting-up-a-recovery-key-for-the-future) explains
  how to close this gap.
- **No image names a release store yet**, so hosts fetch nothing
  automatically. An operator installs new releases with `fortis fetch` and
  `fortis update`. This limits the damage if the key leaks (see 6.4).

---

## 3. The normal flow, step by step

```mermaid
flowchart TD
    B["1. Build in FortisNet/node<br/>make native-release VERSION=V"] --> S["2. scripts/submit-node-release.sh<br/>draft release VERSION + starts workflow"]
    S --> C["3. check job (no secrets)<br/>draft? hashes, sizes, ELF, runtime"]
    C --> A{"4. Reviewer approves<br/>environment release-signing"}
    A --> G["5. sign job<br/>key matches release-public.pem?<br/>sign 2 manifests, publish"]
    G --> P["6. Node OS pin tool<br/>prepares node-release.conf for PR"]
    P --> M["7. Merge PR: build.yml fetches,<br/>checks, builds and publishes images"]
```

| Step | Who | What is checked | Typical failure message |
| --- | --- | --- | --- |
| 1. Build | GitHub Actions on a numbered tag push, or a maintainer for a manual build | `make lean-verify` must pass first. The build writes `dist/native-releases/V/{x86_64,aarch64}/{fortis-node,manifest}` | (build errors) |
| 2. Submit | GitHub Actions, or a maintainer using `gh` | Both architectures present, same source and version, program hash equals manifest. No GitHub release exists for the tag | `VERSION already exists. A node release is never replaced; build the next version.` |
| 3. check | GitHub Actions, no secrets | Still a draft. No `.sig` already in it. Manifest ≤ 1024 bytes. `version architecture runtime` equals `V ARCH linux-musl-static-v1`. SHA-256 and size match. ELF machine is correct. No `INTERP` (fully static). The numbered tag or full SHA resolves to a commit on FortisNet/node `main` and both manifests name it | `... is not a draft`, `The draft already holds a signature.`, `The ... manifest describes something else: ...` |
| 4. Approve | A required reviewer of `release-signing` | A person reads the run summary (program hashes, source commit, manifest hashes) | The run waits forever if nobody can approve |
| 5. sign | GitHub Actions, holds the secret | The secret is set. Its public half equals node's `release/release-public.pem`. The manifests are the ones `check` hashed. Each signature verifies right after it is made | `The environment has no RELEASE_SIGNING_KEY.`, `The signing key is not the one of release/release-public.pem.` |
| 6. pin | Node OS maintainer | Runs `./tools/pin-node-release.sh VERSION` to verify the release and prepare `image/node-release.conf` for a pull request | `Verified and pinned` |
| 7. Images | `build.yml` on the PR into `main` and on `main` | `fetch-node-release.sh`, then `build-image.sh`, then container tests | `Fetch the pinned, signed node release` fails with 404 if the pinned release is gone |

**Naming.** The tag equals the version in the manifest. Push a tag such
as `0.0.2` in FortisNet/node to start the draft build for that version.
[Node release guide](https://github.com/FortisNet/node/blob/main/docs/releasing-node.md)

**commit-SHA versions** (`commit-<40 hex>`) are signed and published, but
the signed channel workflow accepts numbered releases. Use
`fortis update-commit SHA` to install a commit build on a host
([releases.md](releases.md#install-a-build-by-git-commit)), not for images.

### Build provenance for the node executable

For numbered releases built by the tagged workflow, each architecture's
build produces an attestation for the digest of its executable. The
signing workflow checks the provenance when the draft includes it. The
published bundle can be verified against the build workflow, source tag
and commit recorded in the verified manifest.
[Tagged build workflow](https://github.com/FortisNet/node/blob/main/.github/workflows/build-tagged-release.yml) ·
[Verify a published node download](https://github.com/FortisNet/node/blob/main/docs/releasing-node.md#verify-a-published-download)

A manually submitted build can have a valid release signature without a
build attestation. The signature authenticates the manifest and the
manifest's digest identifies the executable. To verify how a bundled
node was built, check for an attestation covering that exact executable
in the corresponding FortisNet/node release. Node OS build provenance
covers the assembly of the OS image.

### Signing the FortisWire gateway

The x86-64 disk image carries a gateway when `image/fortiswire-gateway.conf`
pins one. It stays off until an operator sets it up
([managed gateway](fortiswire-managed-gateway.md)). To make a new package:

1. Start the workflow with a full commit on FortisWire `main`:
   `gh workflow run sign-fortiswire-gateway.yml --repo FortisNet/node-os --ref main -f revision=<commit>`.
   Its first job has no secrets. It builds the package from source, with the
   FortisAuth commit that FortisWire names, and checks it.
2. Compare the commit and manifest hash in the run summary, then approve the
   run. The second job checks that its key matches `image/release-public.pem`,
   signs that manifest and publishes the release `fortiswire-gateway-<commit>`.
   A published gateway is never replaced.
3. Open a pull request with the three lines from the release notes in
   `image/fortiswire-gateway.conf`. Every image build then downloads the
   package and checks the pinned hash, the signature, each file and the
   commit. The disk boot tests fail if the gateway is on by default.

The two London hosts need a gateway with eight dedicated channels. Add
`-f profile=london` to build that package. It also holds PID 1, the base
firewall, the health receipt program, the registration agent and the script that
moves a host to the native layout, all under one signature. The agent comes from
the node commit in `NODE_REVISION` of the workflow. Its release is named
`fortiswire-gateway-london-<commit>-<Node OS commit>`. Do not pin it: an image
build refuses it.

Removing the pin file builds disks without a gateway. Never edit the hash by
hand to make a build pass.

### Signing the update channels

Publishing a node release makes its signed executable and manifest
available. The separate **Publish signed node channel** workflow updates
the indexes that hosts use to discover releases. Its preparation job
verifies the selected release's manifests and prepares and attests an
index for each architecture. After reviewer approval, the protected job
checks the exact index bytes and their provenance, signs the indexes and
publishes them to the selected channel. The host verifies the channel
index and then verifies the selected release before installing it.
[Channel workflow](https://github.com/FortisNet/node/blob/main/.github/workflows/publish-node-channel.yml) ·
[Host update process](releases.md#automatic-updates)

---

## 4. What exists after a release, and what depends on it

| Thing | Depends on the GitHub release still existing? |
| --- | --- |
| Hosts already running | **No.** The release is baked into the image, and the host has its own copy |
| Images already published (`v0.1.0`, `edge`, container images in the registry) | **No.** They contain the release |
| New image builds in CI (every PR and every push to `main`) | **Yes.** `fetch-node-release.sh` downloads it on every build |
| `fortis fetch` / `fortis update` on a host | Only if that host's store or source points at it |

So deleting the pinned node release breaks **new builds only**, but it
breaks all of them, including pull requests that have nothing to do with
the node.

---

## 5. Finding the cause

| What you see | Likely cause | Go to |
| --- | --- | --- |
| CI step **Fetch the pinned, signed node release** fails with 404 | The release named in `node-release.conf` was deleted, or its files were removed | [6.1](#61-the-pinned-node-release-was-deleted) |
| CI fetch fails with a hash or signature error | The release was changed after pinning (should be impossible), or `node-release.conf`/`release-public.pem` was edited by hand | [6.1](#61-the-pinned-node-release-was-deleted), then check the history of both files |
| Sign workflow waits at **Sign and publish** and nobody can approve | No required reviewers are available, or the environment was deleted | [6.2](#62-the-signing-run-cannot-be-approved) |
| `The environment has no RELEASE_SIGNING_KEY.` | Secret deleted, or set as a repository secret instead of an environment secret, or the workflow ran from a branch the environment does not allow | [6.3](#63-the-secret-is-missing-or-does-not-match) |
| `The signing key is not the one of release/release-public.pem.` | The secret was replaced by another key, or someone changed `release-public.pem` | [6.3](#63-the-secret-is-missing-or-does-not-match) |
| `... is not a draft: a published node release is never signed again.` | That version was already published | Build and submit the next version |
| `VERSION already exists` from `submit-node-release.sh` | Same version used twice, or a failed earlier draft still exists | Delete the **draft** (never a published one) or use the next version |
| The private key is gone, with no offline copy | Lost key | [6.4](#64-the-release-key-is-lost-or-exposed) |
| The private key may have leaked | Exposed key | [6.4](#64-the-release-key-is-lost-or-exposed) |
| The images build, but the node does not start in the container test | A problem in the node or host interface, not in signing | [6.5](#65-the-release-is-signed-but-the-node-does-not-start) |

---

## 6. Runbooks

### 6.1 The pinned node release was deleted

This happened on 2026-11-28 ([section 10](#10-what-was-found-out-in-november-2026)).

First, confirm it:

```sh
cat image/node-release.conf                      # which tag is pinned
gh release list --repo FortisNet/node         # is that tag still there?
```

Then choose one of the following options. **A** is the normal fix.

**A. Build, sign and pin a new node release (preferred).**

1. In a **clean clone** of FortisNet/node at the commit you want (don't use
   someone's working copy that has uncommitted changes):
   ```sh
   git clone https://github.com/FortisNet/node.git node-release-build
   cd node-release-build && git checkout <commit>
   make lean-verify
   make native-release VERSION=<version>     # e.g. commit-<full SHA> or 1.2.3
   ```
2. Before submitting, emulate locally with a throwaway key
   ([section 9](#9-emulating-the-whole-flow-locally-with-a-throwaway-key)).
   Above all, run `test-container.sh`: a signed release that does not start
   is a wasted version number.
3. For a numbered release, push its bare Git tag on that exact commit.
   The tag workflow stages the draft automatically. For a manual submission
   when there is no draft, run from node: `./scripts/submit-node-release.sh dist/native-releases/<version>`
4. Approve the **Sign node release** run, then review and merge the pull
   request for the pin. CI turns green once `node-release.conf` points at the
   new release.
5. Update every open pull request (merge or rebase `main` into it) so its
   build uses the new pin.

**B. Upload the very same files again.** If an exact copy of the deleted
release still exists (for example `dist/node-release/` from an earlier
fetch, which `fetch-node-release.sh` already checked), the same unsigned
programs and manifests can be submitted again under the same version. The
tag no longer exists, so `submit-node-release.sh` accepts it. The new
signatures will differ from the old ones (ECDSA signatures are randomized),
but the pin holds only the **manifest** hashes, so the current
`node-release.conf` keeps working without a change. Use this only when the
maintainer wants the old release back. In 2026-11 the maintainer chose
**not** to do this, because the release was deleted on purpose.

**C. Build without images for a while.** Remove `image/node-release.conf`
in a pull request. `build.yml` then builds and publishes the orchestrator
only, and says so in the release notes. This weakens nothing, because no
image is made, and it unblocks unrelated pull requests. Put the file back
(by option A) before the next image release.

**Never** make CI green by editing the hashes in `node-release.conf` by
hand, pointing `source` at an unofficial copy, or loosening
`fetch-node-release.sh`.

### 6.2 The signing run cannot be approved

- Settings → Environments → `release-signing`: check that **Required
  reviewers** lists at least one person who can act now, and that
  **Deployment branches** is `main` only.
- If the environment was deleted, create it again with the same name, add
  reviewers, and put the secret back (6.3). The workflow refers to it by
  name.
- A run that waited too long can simply be started again:
  `gh workflow run sign-node-release.yml --repo FortisNet/node --ref main -f version=<version>`.
  The draft is still there and the `check` job runs again.

### 6.3 The secret is missing or does not match

The secret must be an **environment** secret, and its public half must
equal `image/release-public.pem`.

On the maintainer's trusted computer, with the offline copy of the private
key:

```sh
# Is this the right key? The two hashes must be equal.
openssl pkey -in release-private.pem -pubout -outform DER | sha256sum
openssl pkey -pubin -in image/release-public.pem -outform DER | sha256sum

# Put it back as the environment secret.
gh secret set RELEASE_SIGNING_KEY --env release-signing --repo FortisNet/node < release-private.pem
```

Then move the private key back to offline storage and remove it from the
computer. Start the workflow again (6.2).

If nobody has a copy of the key whose public half is in
`release-public.pem`, the key is lost. Go to 6.4.

**Never fix a mismatch by replacing `release-public.pem` with the public
half of some other key "to make it match".** That is a key rotation, and it
has the consequences in 6.4.

### 6.4 The release key is lost or exposed

**What is at stake.** Every host made from an image so far trusts only the
old public key. There is no command to give a host a new key, and no image
carries a recovery key (2.4).

| | Lost (nobody has the private key) | Exposed (someone else may have it) |
| --- | --- | --- |
| Risk to existing hosts | None now. They can't receive new node releases signed by a new key | An attacker can sign lists and releases that those hosts accept. Today no image names a store, so an attacker would also need the operator to run `fortis fetch`/`fortis update` from their source, but that safeguard is weak |
| Urgency | Plan it | **Immediately** |

Steps (the same for both, but for an exposed key do 1 right away):

1. **Exposed:** delete the secret (`gh secret delete RELEASE_SIGNING_KEY --env release-signing --repo FortisNet/node`),
   check the environment's deployment history for runs nobody expected,
   and tell operators not to install any release until hosts are replaced.
2. Make a new key **and a recovery key** offline (6.6), and put the new
   release key in the secret
   ([releasing.md, "Setting the key up, once"](releasing.md#setting-the-key-up-once)).
3. In one pull request: replace `image/release-public.pem` with the new
   public key. Ship the recovery public key in images as well (6.6). Remove
   `image/node-release.conf` (the old release is signed by the old key and
   will no longer pass the fetch check).
4. Build a node release and submit it (6.1 A). It is signed by the new key,
   and the pin tool writes a new `node-release.conf`.
5. New images are built and published with the new key.
6. **Existing hosts must be rebuilt from the new images.** Move their data
   across: on the old host use `fortis node_backup` and copy the folder over, then
   `fortis restore FOLDER` on the new one ([backup.md](backup.md)). The DID
   and machine keys live in `/var/lib/fortis/keys`. See
   [fortis-did.md](fortis-did.md) for moving an identity to another
   machine.
7. Write the rotation in `CHANGELOG.md`, giving the old and new key
   fingerprints (`openssl pkey -pubin -in release-public.pem -outform DER | sha256sum`),
   so operators can tell which images trust which key.

Images and hosts made before the rotation keep working with the release
they carry. They just can't accept anything signed by the new key.

### 6.5 The release is signed, but the node does not start

Signing proves where a release came from, not that it works. If
`test-container.sh` or a real host shows the node failing, read
`/var/lib/fortis/state/log/node.log` (`fortis status` shows the state).
Fix the node and build the **next** version. Don't sign a release before
the local container test passes ([section 9](#9-emulating-the-whole-flow-locally-with-a-throwaway-key)).
Two known causes:

- The node needs something new from the host: check `host_interface` in
  [releases.md](releases.md#which-releases-a-host-can-run).
- The node expects paths or listening addresses that the host does not
  provide. Compare the node's `FORTIS_*` settings with the ones
  `first_boot.cpp` writes into `/etc/fortis/node.env`.

### 6.6 Setting up a recovery key for the future

This is the one change that would turn a future key loss from "rebuild
every host" into "sign one release with the recovery key". It needs a small
code change, which has not been made yet:

1. Offline: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out recovery-private.pem`
   and `openssl pkey -in recovery-private.pem -pubout -out recovery-public.pem`.
   Store the private half offline, separately from the release key. It
   never goes to GitHub.
2. Commit `recovery-public.pem` as `image/recovery-public.pem`.
3. Change `build-image.sh` to install it as
   `/usr/share/fortis/recovery-public.pem`, next to `release-public.pem`.
   `first_boot.cpp` already picks it up.
4. Document how something signed with the recovery key reaches a host.
   Today that would be by hand, with `openssl dgst -sha256 -sign` on the
   offline machine and `fortis update FOLDER` on the host. A way to move a
   host to a new primary key (a signed "key change" release) is also not
   built yet.

Only hosts made from images that carry the recovery key benefit.

---

## 7. Deleting old node releases safely

Old node releases may be deleted. They aren't needed forever, but delete
them **in this order**:

1. A newer node release is signed and published (6.1 A).
2. Its pin pull request is merged, so `main`'s `node-release.conf` names
   the new one.
3. Every open pull request has `main` merged in (otherwise its builds still
   fetch the old one and fail).
4. Nobody plans to rebuild an old tag that pins the old release. Building
   `v0.1.0` again would fetch the release it pinned.
5. Delete the GitHub release with `gh release delete TAG --repo FortisNet/node`.
   This preserves the Git source tag. Check signed channels for remaining
   references before removing the release assets.

Hosts and published images are not affected by the deletion (section 4).
If unsure, keep the release. It costs only storage.

---

## 8. Making a new node release: the commands

```sh
# In a clean clone of FortisNet/node
make lean-verify
make native-release VERSION=1.2.3            # writes dist/native-releases/1.2.3/

# Still in FortisNet/node, after the local emulation in section 9 passed
./scripts/submit-node-release.sh dist/native-releases/1.2.3
# open the printed Actions link, read the summary, Approve

# In a separate FortisNet/node-os checkout, prepare and review the image pin
./tools/pin-node-release.sh 1.2.3
```

Check the manifests before submitting. Each should contain `format=2`,
`version=<version>`, `architecture=<arch>`, `runtime=linux-musl-static-v1`,
`storage_epoch=1`, the program's `sha256` and `bytes`, and `source_commit`
(the full commit). `host_interface` is optional, and 1 if missing.

---

## 9. Emulating the whole flow locally with a throwaway key

This proves that a node build will be accepted, will start and will serve,
**before** a real signature is spent on it. It uses a test key that exists
only on your computer. Work in a scratch folder outside every repository.

```sh
S=/path/to/scratch                     # outside any repository
mkdir -p "$S/test-key"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$S/test-key/private.pem"
openssl pkey -in "$S/test-key/private.pem" -pubout -out "$S/test-key/public.pem"

# 1. node release: clean clone, gate, build both architectures
git clone https://github.com/FortisNet/node.git "$S/node" && cd "$S/node" && git checkout <commit>
make lean-verify
make native-release VERSION=<version>

# 2. sign a COPY with the test key (keep the real folder unsigned for submission)
cp -R "dist/native-releases/<version>" "$S/test-signed"
for a in x86_64 aarch64; do
  openssl dgst -sha256 -sign "$S/test-key/private.pem" \
    -out "$S/test-signed/$a/manifest.sig" "$S/test-signed/$a/manifest"
done

# 3. node-os: gate and an orchestrator release
cd /path/to/node-os
make verify
make release VERSION=local-$(git rev-parse --short HEAD)

# 4. images with the TEST public key, into the scratch folder
FORTIS_IMAGE_DIR="$S/images" ./image/build-image.sh "$S/test-signed" "$S/test-key/public.pem" dist/local-<commit>
docker load < "$S/images/fortis-node-os-aarch64-<commit>.docker.tar.gz"   # your own CPU's architecture

# 5. the end-to-end test: first boot, certificate from a stand-in CA, node install, HTTPS
./image/test-container.sh fortis-node-os:<commit>-aarch64
```

Afterwards: delete `$S/test-key`, the test-signed copy, the scratch images,
the loaded `fortis-node-os:*` test images, any `fortis-host-test-*`
containers, and `dist/local-*`. None of it may be pushed or published.

Notes:

- `test-container.sh` only works for the computer's own architecture (the
  node starter does not work under emulation). On Apple Silicon, test
  aarch64.
- `make verify` writes `build-verify/report.json`. Running only one stage
  leaves the report incomplete. Don't edit files while the gate runs, or it
  fails.
- Measured on an Apple Silicon laptop: node `lean-verify` about 4 min, node
  build about 1:40 (aarch64) and 2:10 (x86_64), `make release` about 2:45.

---

## 10. What was found out in November 2026

What was observed, so nobody has to find it again:

- **2026-11-28**: the maintainer deleted the only pinned node release,
  `node-node-9ed7c09016ee`, on purpose. From then on, the images job failed
  with 404 at **Fetch the pinned, signed node release** on every pull
  request and on `main`, and no images were published.
- Published images (`v0.1.0`, `edge`) and all hosts kept working. They
  carry node `node-9ed7c09016ee` inside.
- After the deletion, the only releases on GitHub were `v0.1.0` and
  `Edge (main)`. There was no node release at all.
- **`main` has no required status checks**, so a red images job does not
  block merging. Watch for it, because an unnoticed red `main` means
  nothing gets published.
- An exact copy of the deleted release still existed locally in
  `node-os/dist/node-release/`, already checked by `fetch-node-release.sh`.
  Option 6.1 B would have restored it, but the maintainer declined.
- The maintainer asked whether the signing requirement could be hidden for
  a while. The answer was no: hosts check signatures themselves, so an
  unsigned image would install nothing, and the check is what makes "only
  signed releases run" true. Option 6.1 C is the safe way to unblock CI.
- **Local emulation of a new release from node `main` at `73b0f9f54588`:**
  - `make lean-verify` passed, and both architectures built. The manifests
    were as expected (`format=2`, `runtime=linux-musl-static-v1`,
    `storage_epoch=1`, full `source_commit`, no `host_interface`).
  - node-os `make verify` passed, `make release` built, and
    `build-image.sh` with a throwaway key built all three images.
  - **`test-container.sh` on aarch64 failed.** The host configured itself,
    but the node did not start. It logged
    *"Failed to open node error storage"*, *"Unable to restore node error
    summaries"* and *"bind/listen: Address not available"*.
  - So that node commit does not run under Node OS as the images set it up.
    It was not submitted for signing. The likely causes are a storage path
    and a listening address that the node expects and the host does not
    give it (6.5). This was not investigated further, because both
    repositories were still changing.
- `sign-release.sh` now signs `keyd.manifest` as well, and `build-image.sh`
  requires `fortis-keyd` and `keyd.manifest` in the orchestrator release.
  An orchestrator release made before the key service existed can no
  longer be used to build images.
- The recovery key is implemented in the orchestrator, but no image ships
  it (2.4, 6.6).

**Open items (as of 2026-11-29):** fix the node start failure, then make
and submit a node release (6.1 A). Decide whether to add a recovery key
(6.6). Until a release is pinned, CI images stay red. Use 6.1 C if that
blocks other work.

---

## 11. Checklist for an AI agent

Before you act:

- [ ] Read [section 1](#1-rules-that-never-bend). You may not sign with a
      real key, bypass a check, push, merge or delete a release unless the
      maintainer asks for that specific action.
- [ ] Get the facts: `cat image/node-release.conf`,
      `gh release list --repo FortisNet/node`, and the failing step's
      log (`gh run view <id> --log-failed`).
- [ ] Find the symptom in [section 5](#5-finding-the-cause) and follow only
      that runbook.

While you work:

- [ ] Build node releases from a **clean clone**, never from someone's
      working copy.
- [ ] Emulate with a throwaway key in a scratch folder
      ([section 9](#9-emulating-the-whole-flow-locally-with-a-throwaway-key))
      and run `test-container.sh` before anything is submitted.
- [ ] Tell the maintainer exactly what will be signed (version, source
      commit, manifest hashes). The approval is theirs.
- [ ] Don't build images or run long builds if the maintainer says the
      code is still changing.

When you finish:

- [ ] Verify the published program and signatures in `FortisNet/node`.
      Run the [release audit](releasing.md#release-ownership) against
      `FortisNet/node-os`. It should find no standalone node release,
      draft, or channel index.
- [ ] Delete the test key, test-signed copies, scratch images, loaded test
      Docker images and test containers.
- [ ] Check that nothing secret or personal is in `git diff`.
- [ ] Report what passed, what failed (with the message) and what was
      skipped. Don't round a failure up to a success.
