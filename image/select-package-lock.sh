#!/bin/sh
# Select a complete package inventory without changing signed versions.
set -eu
[ "$#" -eq 2 ] || { echo "Usage: $0 PACKAGE_NAMES ARCHITECTURE_LOCK" >&2; exit 2; }
awk -F '\t' '
  NR == FNR {
    if ($0 ~ /^(#|$)/) next
    if ($0 !~ /^[A-Za-z0-9][A-Za-z0-9+._-]*$/ || wanted[$0]++) bad=1
    next
  }
  $1 in wanted { print; delete wanted[$1]; count++ }
  END {
    for (package in wanted) {
      print "Missing locked package: " package > "/dev/stderr"
      bad=1
    }
    if (bad || !count) exit 1
  }
' "$1" "$2"
