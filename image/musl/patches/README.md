# musl 1.2.6 patches

This series retains the compatibility and security fixes from the
previously verified musl build. The patch files were imported from
[aports at b52cea3](https://github.com/alpinelinux/aports/tree/b52cea3aa8201f39769a614bd1a3d422eafc8a1c/main/musl)
with their original authorship and upstream references. Fortis applies
the checked-in series directly to the pinned upstream musl release.

When bumping musl, compare the new release against the full series and
retain any fixes that are still needed. Check the package loader and
run both container and VM boot qualification before signing.

See the [Node OS musl security review](../../../docs/musl-security-review.md) for the verified backports, supported builds and scan procedure.
