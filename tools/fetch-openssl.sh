#!/usr/bin/env sh
# Fetch and verify the pinned archive using the Node OS source catalog.
set -eu
tools_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
python3 "$tools_dir/fetch_sources.py" openssl >/dev/null
