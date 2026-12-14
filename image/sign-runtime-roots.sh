#!/usr/bin/env sh
# Convert the verified package snapshot to signed, profile-specific root archives.
# Run as root in the offline APK verifier with the release key mounted read-only.
set -eu
export LC_ALL=C

if [ "$#" -ne 3 ]; then
  echo 'Usage: sign-runtime-roots.sh SNAPSHOT APK_PRIVATE_KEY OUTPUT_DIRECTORY' >&2
  exit 2
fi
image_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
snapshot=$1
private_key=$2
output=$3
public_key=$image_dir/apk-repository-public.pem
umask 022
mkdir -p "$output"
work=$(mktemp -d /tmp/fortis-runtime-roots.XXXXXXXX)
trap 'find "$work" -depth -delete' EXIT
trap 'exit 1' HUP INT TERM
openssl pkey -in "$private_key" -pubout -out "$work/project.pub"
cmp "$work/project.pub" "$public_key"
(cd "$snapshot" && sha256sum -c INDEX_SHA256SUMS)
awk 'NR == FNR { omitted[$1]=1; next } !($1 in omitted) && $0 !~ /^#/' \
  "$image_dir/packages.no-apk.remove" "$image_dir/packages.container" > "$work/container.names"

pack_root() (
  architecture=$1
  profile=$2
  lock=$3
  root=$work/$architecture-$profile
  mkdir "$root"
  "$image_dir/install-signed-root.sh" "$snapshot" "$public_key" "$architecture" "$lock" "$root"
  if [ -e "$root/sbin/apk" ] || [ -L "$root/sbin/apk" ] ||
    [ -e "$root/etc/apk/keys" ] || [ -L "$root/etc/apk/keys" ]; then
    echo "Unexpected package manager or keys in $architecture/$profile." >&2
    exit 1
  fi
  if [ "$profile" = container ]; then
    test ! -e "$root/usr/lib/fortis/kernel/bzImage"
  else
    test -s "$root/usr/lib/fortis/kernel/bzImage"
    test -x "$root/usr/bin/limine"
  fi
  if [ "$profile" = vm-reduced ]; then
    grep -Fxq profile=vm "$root/usr/share/fortis/busybox.provenance"
  fi
  archive=$work/$architecture/$profile.rootfs.tar.gz
  tar --sort=name --mtime=@0 --numeric-owner --xattrs --xattrs-include='*' -C "$root" -cf "$archive.tmp" .
  gzip -n -c "$archive.tmp" > "$archive"
  rm "$archive.tmp"
  openssl dgst -sha256 -sign "$private_key" -out "$archive.sig" "$archive"
  openssl dgst -sha256 -verify "$public_key" -signature "$archive.sig" "$archive"
  find "$root" -depth -delete
)

for architecture in x86_64 aarch64; do
  mkdir "$work/$architecture"
  lock=$snapshot/$architecture.tsv
  "$image_dir/select-package-lock.sh" "$work/container.names" "$lock" > "$work/container.tsv"
  pack_root "$architecture" container "$work/container.tsv"
  if [ "$architecture" = x86_64 ]; then
    pack_root "$architecture" vm "$lock"
    awk -F '\t' 'NR==FNR { version[$1]=$2; next }
      $1 in version { print $1 "\t" version[$1]; delete version[$1]; next }
      { print } END { if (length(version)) exit 1 }' "$snapshot/busybox-vm.tsv" "$lock" > "$work/vm-reduced.tsv"
    pack_root "$architecture" vm-reduced "$work/vm-reduced.tsv"
  fi
done

for architecture in x86_64 aarch64; do
  test ! -e "$output/$architecture" || { echo "Output already exists: $output/$architecture" >&2; exit 1; }
done
for architecture in x86_64 aarch64; do
  mv "$work/$architecture" "$output/$architecture"
done
