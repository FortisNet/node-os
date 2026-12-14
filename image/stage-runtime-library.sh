#!/bin/sh
# Record a reproducible build sysroot fragment for the runtime packager.
set -eu
name=$1
shift
if [ "$#" -eq 0 ]; then set -- usr; fi
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C /tmp/stage -cf "/output/$name.tar" "$@"
{
  printf 'toolchain=%s\n' "$TOOLCHAIN_ID"
  printf 'source_sha256=%s\n' "$(sha256sum /inputs/source.tar | cut -d ' ' -f 1)"
  if [ -f /tmp/recipe-provenance ]; then cat /tmp/recipe-provenance; fi
} > "/output/$name.provenance"
cd /output
sha256sum "$name.tar" "$name.provenance" > SHA256SUMS
