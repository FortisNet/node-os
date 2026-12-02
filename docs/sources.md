# Pinned upstream sources

[image/sources.json](../image/sources.json) records the external components in
the first round of Node OS source builds. The x86_64 release disk builds
its default kernel from the Linux entry. Alpine packages supply the
userspace and the kernel for the separate boot-check image.

| Field | Purpose |
| --- | --- |
| `name`, `version` | Component name used by the fetcher and upstream release version. |
| `url`, `sha256` | HTTPS archive URL and the SHA-256 of that exact downloaded file. |
| `license` | Upstream license or license expression for the component. |
| `releasesUrl`, `securityUrl` | Upstream release and security information. Watch the upstream announcements and release notes where the project uses those for fixes. |
| `owner` | Person responsible for reviewing updates. Every entry starts as `unassigned` until the maintainer assigns someone. |
| `status` | An entry marked `planned` documents a candidate release. A `null` checksum means it has yet to be authenticated. The fetcher refuses planned entries. Remove `status` only when the pin is complete. |

The `references` map points to [the gVisor runtime pin](../sandbox/gvisor_runtime.json)
and [the Mbed TLS archive pin](../tools/fetch-mbedtls.sh). Keep the version
and digest in the files that already control those inputs.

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
