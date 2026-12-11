#!/bin/sh
# Grow the directly mounted GPT root partition and ext4 filesystem once.
set -eu

marker=/var/lib/cloud/.fortis-root-grown
[ ! -e "$marker" ] || exit 0
root_number=$(awk '$5 == "/" { print $3 }' /proc/self/mountinfo)
partition=$(readlink -f "/sys/dev/block/$root_number")
number=$(cat "$partition/partition")
device=/dev/${partition##*/}
volume=${partition%/*}
volume=/dev/${volume##*/}
[ -b "$device" ] && [ -b "$volume" ]
# Keep the start and partition UUID, and fill the available space.
printf ', +\n' | sfdisk -q --no-reread -N "$number" "$volume"
partx -u --nr "$number" "$volume"
resize2fs "$device"
mkdir -p "${marker%/*}"
touch "$marker"
