# Node OS musl review, 14 December 2026

The [image build for PR 50](https://github.com/FortisNet/node-os/actions/runs/49330594012) reported two generic NVD CPE matches on musl 1.2.6-r101. Grype could not identify Fortis Node OS as a supported distribution. It matched the upstream version without accounting for the Fortis backports.

| Advisory | Severity | Evidence in the runtime build |
|---|---|---|
| [CVE-2026-40200](https://www.openwall.com/lists/oss-security/2026/04/10/13) | High | [Three qsort corrections](../image/musl/patches/CVE-2026-40200.patch) include the upstream fix for the double-word bit count. |
| [CVE-2026-6042](https://www.openwall.com/lists/oss-security/2026/04/02/10) | Medium | [The iconv change](../image/musl/patches/CVE-2026-6042.patch) corrects GB18030 conversion and bounds the lookup work. |

The [build recipe](../image/musl/compile.sh) applies both files from the [series](../image/musl/patches/series) before compilation. Rebuilds with the original toolchains reproduced the complete musl archives and provenance records byte for byte. The loader in each single-layer container matched the rebuilt libc and the SHA-256 recorded by Syft. No package rebuild or version change was needed for distribution.

| Architecture | SHA-256 of the loader | Raw high / medium | Remaining high / medium |
|---|---|---|---|
| x86_64 | `90161223fc2739177f476daccb59dd672466a1c7e7d1551e83f4fba1a2e39734` | 1 / 1 | 0 / 0 |
| aarch64 | `88cb5a967fa54029a1f59bcb5e43d2c8ebcfd52b4d81f4d8066aaced872f3ef2` | 1 / 1 | 0 / 0 |

Grype 0.122.1 with database v6.1.10 built 2026-12-14 06:33 UTC returned the same results on the Docker archives and SPDX inventories. Neither scan reported critical findings. This review covers the two reported runtime package findings. It does not certify the entire operating system, statically linked software, or any other release.

## Repeat the review

Use the matching SPDX and Docker archive from the same trusted image build. Run from the repository root with `arch`, `sbom` and `archive` set for that build. Repeat for each architecture. Keep the raw reports alongside the reviewed results.

```sh
set -eu
work=$(mktemp -d)
gzip -dc "$archive" > "$work/image.tar"
grype "sbom:$sbom" -o json > "$work/raw-sbom.json"
grype "docker-archive:$work/image.tar" -o json > "$work/raw-image.json"
python3 tools/musl_vex.py "$arch" "$sbom" > "$work/musl.json"
for source in "sbom:$sbom" "docker-archive:$work/image.tar"; do
  grype "$source" --vex "$work/musl.json" --show-suppressed --fail-on medium
done
```

[OpenVEX](https://oss.anchore.com/docs/guides/vulnerability/filter-results/) records the two findings as fixed for the exact Fortis APK identity. Grype matches VEX by package, so never reuse the document across images. The [generator](../tools/musl_vex.py) checks the loader hash, package identity, patch bytes and series membership before issuing a document. A changed build gets the unadjusted scan. The build summary retains the reviewed rows. The weekly registry scan stays independent.

For a changed loader, rebuild from the pinned sources and verify the installed bytes and provenance before changing any digest. The packaging step now rejects an old aports digest alone as evidence for musl.
