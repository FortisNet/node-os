#!/usr/bin/env sh
# Build the FortisNet node host images: a machine or container made from one
# configures itself, obtains a certificate for its address, installs the node
# release baked in here and shows its first page, with nobody logging in.
#
#   build-image.sh NODE_RELEASE RELEASE_PUBLIC_KEY ORCHESTRATOR_RELEASE
#
#   NODE_RELEASE          a node release folder, node/dist/native-releases/VERSION,
#                         holding x86_64/ and aarch64/, each signed (fortis-node,
#                         manifest, manifest.sig)
#   RELEASE_PUBLIC_KEY    the public half of the key that signed them; the
#                         images will trust releases signed by this key, and
#                         no other
#   ORCHESTRATOR_RELEASE  a release of this repository folder, dist/VERSION,
#                         holding x86_64/ and aarch64/
#
# Output, in dist/image/, always all three, named after the commit
# they were built from, as every image is:
#
#   fortis-node-os-x86_64-COMMIT.qcow2            a disk a cloud boots
#   fortis-node-os-x86_64-COMMIT.docker.tar.gz    the same files as a container image
#   fortis-node-os-aarch64-COMMIT.docker.tar.gz   the container image for ARM servers
#
# A container image is a disk's root filesystem without the kernel and
# bootloader, which a container cannot use. The ARM one is made the same way,
# from Alpine's ARM disk image. The orchestrator finds out at start whether
# it runs in a container or on a machine.
#
# System packages come from the published snapshot pinned in
# image/apk-snapshot.conf. Assembly verifies the signatures and installs the
# locked inventory with networking disabled. The pinned cloud base supplies
# partitioning and first-boot defaults. The x86 disk gets its kernel and
# Limine from the signed packages; FORTIS_KERNEL_ARTIFACTS optionally supplies
# an independent kernel build for comparison.
#
# Set FORTIS_DIRECT_ROOTFS=1 to build experimental containers directly from
# the signed packages. This emits both container architectures with a -direct
# suffix and skips the VM disk. FORTIS_DIRECT_VM=1 builds the same containers
# plus a fresh x86_64 VM disk. Set FORTIS_VM_INIT=1 to use Fortis process 1
# in the direct VM, or FORTIS_VM_PROVISION=1 to add Fortis first boot.
# FORTIS_VM_STATE_VOLUME=1 also requires a dedicated ext4 state volume.
# FORTIS_VM_NO_APK=1 selects the state-volume VM and containers without on-host APK.
# FORTIS_VM_BUSYBOX=1 selects the reduced BusyBox from the signed snapshot.
# With no profile flags, build the single-disk Fortis provisioning image.
# Set FORTIS_VM_PROVISION=0 on its own to use the Alpine cloud disk seed.
#
# The seeded build container runs privileged to mount the scratch filesystem.
set -eu

image_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root_dir=$(CDPATH='' cd -- "$image_dir/.." && pwd)
if [ "$#" -ne 3 ]; then
  sed -n '2,/^set -eu$/p' "$0" | sed '$d; s/^# \{0,1\}//'
  exit 2
fi
node_release=$(CDPATH='' cd -- "$1" && pwd)
public_key=$(CDPATH='' cd -- "$(dirname -- "$2")" && pwd)/$(basename -- "$2")
orchestrator=$(CDPATH='' cd -- "$3" && pwd)
field() { sed -n "s/^$1=//p" "$2"; }
[ -f "$public_key" ] || { echo "Missing $public_key" >&2; exit 2; }
for architecture in x86_64 aarch64; do
  for file in "$node_release/$architecture/fortis-node" "$node_release/$architecture/manifest" \
    "$node_release/$architecture/manifest.sig" "$orchestrator/$architecture/native-controller" \
    "$orchestrator/$architecture/controller.manifest" "$orchestrator/$architecture/fortis-keyd" \
    "$orchestrator/$architecture/keyd.manifest"; do
    [ -f "$file" ] || { echo "Missing $file" >&2; exit 2; }
  done
  # The images trust exactly this key: refuse to bake in a release it did not sign.
  openssl dgst -sha256 -verify "$public_key" -signature "$node_release/$architecture/manifest.sig" \
    "$node_release/$architecture/manifest" >/dev/null ||
    { echo "The $architecture node release is not signed by the given key." >&2; exit 1; }
  # Each release must be what its folder says: a host refuses the other kind.
  for manifest in "$node_release/$architecture/manifest" "$orchestrator/$architecture/controller.manifest" \
    "$orchestrator/$architecture/keyd.manifest"; do
    [ "$(field architecture "$manifest")" = "$architecture" ] ||
      { echo "$manifest is not an $architecture release" >&2; exit 1; }
  done
done
[ "$(field version "$node_release/x86_64/manifest")" = "$(field version "$node_release/aarch64/manifest")" ] ||
  { echo 'The two node releases are different versions.' >&2; exit 1; }

# Explicit profile flags retain their existing behavior, including older profiles.
if [ -z "${FORTIS_DIRECT_ROOTFS+x}${FORTIS_DIRECT_VM+x}${FORTIS_VM_INIT+x}${FORTIS_VM_PROVISION+x}${FORTIS_VM_STATE_VOLUME+x}${FORTIS_VM_NO_APK+x}" ]; then
  FORTIS_VM_PROVISION=1
fi

case "${FORTIS_DIRECT_ROOTFS:-0}" in
  0) direct_rootfs=no ;;
  1) direct_rootfs=yes ;;
  *) echo 'FORTIS_DIRECT_ROOTFS must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_DIRECT_VM:-0}" in
  0) direct_vm=no ;;
  1) direct_vm=yes; direct_rootfs=yes ;;
  *) echo 'FORTIS_DIRECT_VM must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_INIT:-0}" in
  0) vm_init=no ;;
  1) vm_init=yes; direct_vm=yes; direct_rootfs=yes ;;
  *) echo 'FORTIS_VM_INIT must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_PROVISION:-0}" in
  0) vm_provision=no ;;
  1) vm_provision=yes; vm_init=yes; direct_vm=yes; direct_rootfs=yes ;;
  *) echo 'FORTIS_VM_PROVISION must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_STATE_VOLUME:-0}" in
  0) vm_state_volume=no ;;
  1) vm_state_volume=yes; vm_provision=yes; vm_init=yes; direct_vm=yes; direct_rootfs=yes ;;
  *) echo 'FORTIS_VM_STATE_VOLUME must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_NO_APK:-0}" in
  0) vm_no_apk=no ;;
  1) vm_no_apk=yes; vm_state_volume=yes; vm_provision=yes; vm_init=yes; direct_vm=yes; direct_rootfs=yes ;;
  *) echo 'FORTIS_VM_NO_APK must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_BUSYBOX:-0}" in
  0) vm_busybox=no ;;
  1)
    [ "$vm_no_apk" = yes ] ||
      { echo 'FORTIS_VM_BUSYBOX requires FORTIS_VM_NO_APK=1.' >&2; exit 2; }
    vm_busybox=yes
    ;;
  *) echo 'FORTIS_VM_BUSYBOX must be 0 or 1.' >&2; exit 2 ;;
esac
output_dir=${FORTIS_IMAGE_DIR:-$image_dir/../dist/image}
base_url=https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/cloud
base_sha512_x86_64=82908bad6166949b41be00264c1990952c0df0e746a71d6051e9f8a6dadae56cac505f54fcf61b38db9c32d32face832c7cc9879e44bb935ff804fdc5741d93a
base_sha512_aarch64=0476de642495fd3a328c79284bfd8389410a12975562862fe2d21931adb5a71b0622b117208d2799fafafdfc442a5a5765f09d970e373b19219e39cd1c8ae678
snapshot_pin=$image_dir/apk-snapshot.conf
snapshot_url=$(field url "$snapshot_pin")

# Named after its commit and carrying it inside, like every image (README.md).
commit=unknown
checkout=$(git -C "$root_dir" rev-parse --show-toplevel 2>/dev/null || true)
if [ "$checkout" = "$root_dir" ]; then
  commit=$(git -C "$root_dir" rev-parse HEAD 2>/dev/null || echo unknown)
fi
case "$commit" in unknown) short=unknown ;; *) short=$(printf '%s' "$commit" | cut -c1-12) ;; esac
modified=no
if [ "$commit" = unknown ] || [ -n "$(git -C "$root_dir" status --porcelain 2>/dev/null)" ]; then
  modified=yes
  short=$short-modified
fi
if [ "$direct_rootfs" = yes ]; then short=$short-direct; fi
if [ "$vm_init" = yes ]; then short=$short-init; fi
if [ "$vm_provision" = yes ]; then short=$short-provision; fi
if [ "$vm_state_volume" = yes ]; then short=$short-state; fi
if [ "$vm_no_apk" = yes ]; then short=$short-no-apk; fi
if [ "$vm_busybox" = yes ]; then short=$short-busybox-vm; fi
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
digest() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d ' ' -f 1; else shasum -a 256 "$1" | cut -d ' ' -f 1; fi; }

command -v docker >/dev/null || { echo 'Docker is required.' >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo 'Docker daemon is unavailable.' >&2; exit 1; }
mkdir -p "$output_dir"
output_dir=$(CDPATH='' cd -- "$output_dir" && pwd)

work=$(mktemp -d "$output_dir/.image-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
# Use an x86_64 tool image so the packaged Limine utility can update the
# BIOS boot stages even when the Docker host itself is arm64.
disk_tools=$(docker build --platform linux/amd64 -q - < "$image_dir/kernel/Dockerfile.disk")
# Keep these directories owned by the caller so the EXIT trap can remove
# their contents after the privileged container writes the boot files.
mkdir -p "$work/boot/kernel" "$work/boot/limine"

if [ "$vm_init" = yes ]; then
  init_tools=$(docker build --platform linux/amd64 -q - < "$image_dir/kernel/Dockerfile.init")
  docker run --rm --platform linux/amd64 --network none \
    -v "$image_dir/kernel:/src:ro" -v "$root_dir/lib:/lib-src:ro" -v "$work/boot:/out" \
    -e "FORTIS_PROVISION=$vm_provision" "$init_tools" sh -ec '
      g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -static-pie \
        -fstack-protector-strong -Wl,-z,relro,-z,now -s /src/fortis-init.cpp -o /out/fortis-init
      if readelf -l /out/fortis-init | grep -q INTERP; then exit 1; fi
      if [ "$FORTIS_PROVISION" = yes ]; then
        g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -static-pie \
          -fstack-protector-strong -Wl,-z,relro,-z,now -s -I/lib-src \
          /src/fortis-provision.cpp /lib-src/bounded_json.cpp -o /out/fortis-provision
        if readelf -l /out/fortis-provision | grep -q INTERP; then exit 1; fi
      fi
    '
fi

verify_kernel() {
  packaged=$work/boot/kernel
  kernel_pin=$(cd "$root_dir" && PYTHONDONTWRITEBYTECODE=1 python3 -c '
from pathlib import Path
from tools.fetch_sources import load_sources
pin = load_sources(Path("image/sources.json"))["linux"]
print(pin["version"], pin["sha256"])
')
  kernel_version=${kernel_pin% *}
  kernel_release=$(cat "$packaged/kernel.release")
  case "$kernel_release" in
    "$kernel_version"|"$kernel_version"-*) ;;
    *) echo "Kernel release $kernel_release does not match the Linux pin $kernel_version" >&2; exit 1 ;;
  esac
  if [ "$(field source_sha256 "$packaged/kernel.provenance")" != "${kernel_pin#* }" ] ||
     [ "$(field config_sha256 "$packaged/kernel.provenance")" != "$(digest "$image_dir/kernel/config.x86_64")" ]; then
    echo "Packaged kernel does not match the pinned source and configuration" >&2
    exit 1
  fi
  if [ -n "${FORTIS_KERNEL_ARTIFACTS:-}" ]; then
    for artifact in bzImage kernel.release; do
      cmp "$packaged/$artifact" "$FORTIS_KERNEL_ARTIFACTS/$artifact" ||
        { echo "Packaged kernel differs from the independent build: $artifact" >&2; exit 1; }
    done
  fi
}

# build_one ARCHITECTURE DISK: one root filesystem, saved as a container
# image and, when DISK is yes, as a disk image too.
build_one() {
architecture=$1
base_name=alpine-3.24.3-$architecture-tiny-r0.qcow2
case "$architecture" in
  x86_64) expected_sha512=$base_sha512_x86_64 platform=linux/amd64 ;;
  aarch64) expected_sha512=$base_sha512_aarch64 platform=linux/arm64 ;;
esac
output_name=fortis-node-os-$architecture-$short.qcow2
container_name=fortis-node-os-$architecture-$short.docker.tar.gz
container_tag=fortis-node-os:$short-$architecture
if [ "$direct_rootfs" = yes ]; then
  base_name=signed-apk-root
  if [ "$2" = no ]; then output_name=${container_name%.docker.tar.gz}.container; fi
else
  base=$output_dir/$base_name
  if [ ! -s "$base" ]; then
    curl --fail --location --retry 3 --output "$base.download" "$base_url/$base_name"
    mv "$base.download" "$base"
  fi
  if command -v sha512sum >/dev/null 2>&1; then
    actual_sha512=$(sha512sum "$base" | cut -d ' ' -f 1)
  else
    actual_sha512=$(shasum -a 512 "$base" | cut -d ' ' -f 1)
  fi
  [ "$actual_sha512" = "$expected_sha512" ] || { echo "Pinned Alpine $architecture tiny image SHA-512 mismatch." >&2; exit 1; }
fi

index_sha256=$(field "${architecture}_index_sha256" "$snapshot_pin")
lock=$image_dir/package-locks/$architecture.tsv
container_only=no
use_host_no_apk=no
use_vm_init=no
use_vm_provision=no
use_vm_state_volume=no
use_vm_no_apk=no
use_vm_busybox=no
if [ "$direct_rootfs" = yes ] && [ "$2" = no ]; then
  container_only=yes
  profile_lock=$work/$architecture.container.tsv
  "$image_dir/select-package-lock.sh" "$image_dir/packages.container" "$lock" > "$profile_lock"
  lock=$profile_lock
  use_host_no_apk=$vm_no_apk
  if [ "$use_host_no_apk" = yes ]; then
    profile_lock=$work/$architecture.container-no-apk.tsv
    awk -F'\t' 'NR==FNR { omitted[$1]=1; next } !($1 in omitted)' \
      "$image_dir/packages.no-apk.remove" "$lock" > "$profile_lock"
    lock=$profile_lock
  fi
elif [ "$vm_init" = yes ] && [ "$2" = yes ]; then
  use_vm_init=yes
  profile_lock=$work/$architecture.vm-init.tsv
  removed=$work/$architecture.vm-init.remove
  cat "$image_dir/packages.vm-init.remove" > "$removed"
  if [ "$vm_provision" = yes ]; then
    use_vm_provision=yes
    cat "$image_dir/packages.vm-provision.remove" "$image_dir/packages.fortis-layout.remove" >> "$removed"
  fi
  use_vm_state_volume=$vm_state_volume
  use_vm_no_apk=$vm_no_apk
  use_host_no_apk=$use_vm_no_apk
  use_vm_busybox=$vm_busybox
  if [ "$use_vm_no_apk" = yes ]; then
    cat "$image_dir/packages.no-apk.remove" >> "$removed"
  fi
  awk -F'\t' 'NR==FNR { omitted[$1]=1; next } !($1 in omitted)' "$removed" "$lock" > "$profile_lock"
  lock=$profile_lock
fi
snapshot=$work/$architecture
if [ "$use_vm_busybox" = yes ]; then
  vm_lock=$work/$architecture.busybox-vm.tsv
  awk -F '\t' '
    NR==FNR { version[$1]=$2; next }
    $1 in version { print $1 "\t" version[$1]; delete version[$1]; next }
    { print }
    END { if (length(version)) exit 1 }
  ' "$image_dir/package-locks/busybox-vm.tsv" "$lock" > "$vm_lock"
  lock=$vm_lock
  # The container still uses the standard BusyBox package revision.
  snapshot=$snapshot-vm
fi
if [ ! -d "$snapshot" ]; then
  stage_lock=$lock
  if [ "$direct_rootfs" = yes ] && [ "$2" = yes ] && [ "$use_host_no_apk" = no ]; then
    # The later container can retain packages omitted by the VM profile.
    container_lock=$work/$architecture.container.tsv
    "$image_dir/select-package-lock.sh" "$image_dir/packages.container" \
      "$image_dir/package-locks/$architecture.tsv" > "$container_lock"
    stage_lock=$work/$architecture.staging.tsv
    LC_ALL=C sort -u "$lock" "$container_lock" > "$stage_lock"
  fi
  (cd "$root_dir" && PYTHONDONTWRITEBYTECODE=1 python3 -m tools.stage_apk_snapshot \
    "$snapshot_url" "$architecture" "$stage_lock" "$index_sha256" "$snapshot")
fi

privileged=
if [ "$direct_rootfs" = no ]; then privileged=--privileged; fi
docker run --rm ${privileged:+--privileged} --network none \
  -v "$snapshot:/snapshot:ro" \
  -v "$lock:/image.lock:ro" \
  -v "$work/boot:/boot-artifacts" \
  -v "$output_dir:/out" \
  -v "$image_dir:/image:ro" \
  -v "$node_release/$architecture:/node-release:ro" \
  -v "$public_key:/release-public.pem:ro" \
  -v "$orchestrator/$architecture:/orchestrator:ro" \
  -e "BASE_NAME=$base_name" -e "OUTPUT_NAME=$output_name" -e "ARCHITECTURE=$architecture" -e "DISK=$2" \
  -e "DIRECT_ROOTFS=$direct_rootfs" -e "CONTAINER_ONLY=$container_only" -e "USE_VM_INIT=$use_vm_init" -e "USE_VM_PROVISION=$use_vm_provision" \
  -e "USE_VM_STATE_VOLUME=$use_vm_state_volume" -e "USE_VM_NO_APK=$use_vm_no_apk" -e "USE_VM_BUSYBOX=$use_vm_busybox" \
  -e "USE_HOST_NO_APK=$use_host_no_apk" \
  -e "IMAGE_COMMIT=$commit" -e "IMAGE_MODIFIED=$modified" -e "IMAGE_BUILT=$built" \
  -e "IMAGE_TAG=$container_tag" -e "SNAPSHOT_URL=$snapshot_url" -e "INDEX_SHA256=$index_sha256" \
  -e "ORCHESTRATOR_VERSION=$(field version "$orchestrator/$architecture/controller.manifest")" \
  -e "ORCHESTRATOR_SHA256=$(digest "$orchestrator/$architecture/native-controller")" \
  -e "KEYD_SHA256=$(digest "$orchestrator/$architecture/fortis-keyd")" \
  -e "NODE_VERSION=$(field version "$node_release/$architecture/manifest")" \
  -e "NODE_SHA256=$(field sha256 "$node_release/$architecture/manifest")" \
  -e "NODE_SOURCE_COMMIT=$(field source_commit "$node_release/$architecture/manifest")" \
  -e "KEY_SHA256=$(digest "$public_key")" \
  "$disk_tools" sh -euc '
    cd /tmp
    lock=/image.lock
    if [ "$DIRECT_ROOTFS" = yes ]; then
      mkdir /mnt/root
      /image/install-signed-root.sh /snapshot /image/apk-repository-public.pem \
        "$ARCHITECTURE" "$lock" /mnt/root /image/apk-vendor-keys
      if [ "$CONTAINER_ONLY" = yes ] || [ "$USE_VM_PROVISION" = yes ]; then
        /image/prepare-fortis-layout.sh /mnt/root
      fi
      use_openrc=no
      if [ "$DISK" = yes ] && [ "$USE_VM_INIT" = no ]; then use_openrc=yes; fi
      /image/prepare-image-root.sh /mnt/root "$ARCHITECTURE" "$use_openrc"
    else
      qemu-img convert -O raw "/out/$BASE_NAME" disk.raw
      geometry=$(sfdisk --dump disk.raw | awk -F"[=, ]+" "/type=0FC63DAF-8483-4772-8E79-3D69D8477DE4/ {print \$4, \$6}")
      start=${geometry% *}
      sectors=${geometry#* }
      case "$start$sectors" in ""|*[!0-9]*) echo "Root partition not found" >&2; exit 1;; esac
      dd if=disk.raw of=root.img bs=512 skip="$start" count="$sectors" status=none
      [ "$(dumpe2fs -h root.img 2>/dev/null | sed -n "s/^Filesystem volume name: *//p")" = / ] ||
        { echo "Unexpected root filesystem label" >&2; exit 1; }
      mkdir /mnt/root
      mount -o loop root.img /mnt/root
      trap "umount /mnt/root 2>/dev/null || true" EXIT

      [ "$(cat /mnt/root/etc/apk/arch)" = "$ARCHITECTURE" ] ||
        { echo "Base image is not $ARCHITECTURE" >&2; exit 1; }
      mkdir /verified
      /image/install-signed-root.sh /snapshot /image/apk-repository-public.pem \
        "$ARCHITECTURE" "$lock" /verified /image/apk-vendor-keys
      /image/apply-snapshot-root.sh /mnt/root /verified
    fi
    if [ "$USE_HOST_NO_APK" = no ]; then
      install -m 644 /image/apk-repository-public.pem /mnt/root/etc/apk/keys/fortis-apk.pub
      printf "ndx %s%s/Packages.adb\n" "$SNAPSHOT_URL" "$ARCHITECTURE" > /mnt/root/etc/apk/repositories
    else
      [ ! -e /mnt/root/sbin/apk ] && [ ! -d /mnt/root/etc/apk/keys ] ||
        { echo "The whole-image profile still has on-host APK tooling or keys." >&2; exit 1; }
    fi
    if [ "$USE_VM_BUSYBOX" = yes ]; then
      grep -Fxq profile=vm /mnt/root/usr/share/fortis/busybox.provenance
    fi
    if [ "$DISK" = yes ]; then
      # Tiny Cloud expects root device names from the former initramfs.
      # Use sysfs to identify the root device on the direct-boot disk.
      if [ "$DIRECT_ROOTFS" = no ]; then
        printf "\nSKIP_INIT_ACTIONS=expand_root\n" >> /mnt/root/etc/tiny-cloud.conf
      fi
      install -d -m 755 /mnt/root/usr/libexec/fortis
      install -m 755 /image/files/grow-root.sh /mnt/root/usr/libexec/fortis/grow-root.sh
      if [ "$USE_VM_INIT" = yes ]; then
        install -m 755 /boot-artifacts/fortis-init /image/files/vm-start.sh /mnt/root/usr/libexec/fortis/
        install -m 755 /image/files/vm-sandbox.sh /mnt/root/usr/libexec/fortis/
        install -m 644 /image/files/vm-mdev.conf /mnt/root/etc/mdev.conf
        if [ "$USE_VM_PROVISION" = yes ]; then
          install -m 755 /boot-artifacts/fortis-provision /image/files/vm-provision.sh /mnt/root/usr/libexec/fortis/
        fi
        if [ "$USE_VM_STATE_VOLUME" = yes ]; then
          install -m 755 /image/files/mount-state-volume.sh /mnt/root/usr/libexec/fortis/
        fi
      else
        install -m 755 /image/files/fortis-grow-root.openrc /mnt/root/etc/init.d/fortis-grow-root
        ln -s /etc/init.d/fortis-grow-root /mnt/root/etc/runlevels/boot/fortis-grow-root
      fi
      for artifact in bzImage kernel.release kernel.provenance SHA256SUMS; do
        install -m 644 "/mnt/root/usr/lib/fortis/kernel/$artifact" /boot-artifacts/kernel/
      done
      install -m 755 /mnt/root/usr/bin/limine /mnt/root/lib/ld-musl-x86_64.so.1 /boot-artifacts/limine/
      install -m 644 /mnt/root/usr/share/limine/BOOTX64.EFI \
        /mnt/root/usr/share/limine/limine-bios.sys /boot-artifacts/limine/
    fi
    cat /image/packages.why /image/packages.host.why > why.all
    printf "fortis-linux\tSource-built Linux kernel for the x86_64 disk\nfortis-limine\tSource-built Limine firmware and installation tool\n" >> why.all
    awk -F"\t" "NR==FNR {locked[\$1]=1; next} \$1 in locked" "$lock" why.all > why
    : > none
    python3 /image/trim_packages.py /mnt/root/lib/apk/db/installed /mnt/root/etc/apk/world none why plan >/dev/null
    cp plan/packages.tsv "/out/$OUTPUT_NAME.packages.tsv"
    for path in /usr/bin/ssh /usr/bin/sgdisk /usr/share/zoneinfo/UTC; do
      [ ! -e "/mnt/root$path" ] || { echo "$path is still in the image" >&2; exit 1; }
    done

    # The orchestrator, the one key it trusts, and one node release.
    install -d -m 755 /mnt/root/usr/libexec/fortis /mnt/root/usr/share/fortis /mnt/root/usr/share/fortis/node-release
    install -m 755 /orchestrator/native-controller /orchestrator/fortis-keyd /image/files/manage-native-node.sh \
      /image/files/run-native-service.sh /mnt/root/usr/libexec/fortis/
    install -m 755 /image/files/container-start.sh /mnt/root/usr/libexec/fortis/container-start.sh
    install -m 755 /image/files/fortis /mnt/root/usr/sbin/fortis
    install -m 644 /release-public.pem /mnt/root/usr/share/fortis/release-public.pem
    install -m 555 /node-release/fortis-node /mnt/root/usr/share/fortis/node-release/fortis-node
    install -m 444 /node-release/manifest /node-release/manifest.sig /mnt/root/usr/share/fortis/node-release/
    # Services: the firewall early, the orchestrator once the host is up.
    install -m 644 /image/files/nftables.nft /mnt/root/etc/nftables.nft
    install -d -m 755 /mnt/root/etc/fortis/firewall.d
    install -m 644 /image/files/firewall-enforce.nft /image/files/firewall-observe.nft /mnt/root/usr/share/fortis/
    if [ "$CONTAINER_ONLY" = no ]; then
      install -d -m 755 /mnt/root/etc/ssh/sshd_config.d
      install -m 600 /image/files/sshd-fortis.conf /mnt/root/etc/ssh/sshd_config.d/10-fortis.conf
      test -x /mnt/root/usr/sbin/sshd
      if [ "$USE_VM_INIT" = no ]; then
        install -m 755 /image/files/fortis-native.openrc /mnt/root/etc/init.d/fortis-native
        ln -sf /etc/init.d/nftables /mnt/root/etc/runlevels/boot/nftables
        ln -sf /etc/init.d/fortis-native /mnt/root/etc/runlevels/default/fortis-native
      fi
    fi
    printf "image=fortis-node-os\narchitecture=%s\ncommit=%s\nmodified=%s\nbuilt=%s\nbase=%s\nimage_tag=%s\norchestrator=%s\norchestrator_sha256=%s\nkeyd_sha256=%s\nnode=%s\nnode_sha256=%s\nnode_source_commit=%s\nrelease_key_sha256=%s\n" \
      "$ARCHITECTURE" "$IMAGE_COMMIT" "$IMAGE_MODIFIED" "$IMAGE_BUILT" "${BASE_NAME%.qcow2}" "$IMAGE_TAG" \
      "$ORCHESTRATOR_VERSION" "$ORCHESTRATOR_SHA256" "$KEYD_SHA256" "$NODE_VERSION" "$NODE_SHA256" \
      "${NODE_SOURCE_COMMIT:-unknown}" "$KEY_SHA256" > /mnt/root/etc/fortis-image
    printf "apk_snapshot=%s\napk_index_sha256=%s\n" "$SNAPSHOT_URL" "$INDEX_SHA256" >> /mnt/root/etc/fortis-image
    if [ "$CONTAINER_ONLY" = yes ] && [ "$USE_HOST_NO_APK" = yes ]; then
      printf "container_os_updates=image-replacement\n" >> /mnt/root/etc/fortis-image
    fi
    chmod 644 /mnt/root/etc/fortis-image
    for path in /usr/bin/crun /usr/bin/wg /usr/sbin/nft /usr/libexec/fortis/native-controller \
      /usr/libexec/fortis/fortis-keyd /usr/sbin/fortis \
      /usr/share/fortis/node-release/fortis-node; do
      [ -e "/mnt/root$path" ] || [ -L "/mnt/root$path" ] || { echo "Missing $path in image" >&2; exit 1; }
    done
    df -m /mnt/root | tail -n 1
    if [ "$DIRECT_ROOTFS" = yes ] && [ "$DISK" = yes ]; then
      if [ "$USE_VM_INIT" = yes ]; then
        printf "vm_init=fortis\n" >> /mnt/root/etc/fortis-image
      fi
      if [ "$USE_VM_PROVISION" = yes ]; then
        printf "vm_provision=fortis\n" >> /mnt/root/etc/fortis-image
      fi
      if [ "$USE_VM_STATE_VOLUME" = yes ]; then
        printf "vm_state_volume=fortis-state\n" >> /mnt/root/etc/fortis-image
      fi
      if [ "$USE_VM_NO_APK" = yes ]; then
        printf "vm_os_updates=image-replacement\n" >> /mnt/root/etc/fortis-image
      fi
      if [ "$USE_VM_BUSYBOX" = yes ]; then
        printf "vm_busybox=reduced\n" >> /mnt/root/etc/fortis-image
      fi
      /image/kernel/create-disk.sh /mnt/root /boot-artifacts/kernel /boot-artifacts/limine /boot-artifacts/release.qcow2
      exit
    fi
    if [ "$DISK" = yes ]; then
      umount /mnt/root
      e2fsck -fy root.img >/dev/null
      zerofree root.img
      dd if=root.img of=disk.raw bs=512 seek="$start" conv=notrunc status=none
      qemu-img convert -O qcow2 -c disk.raw "/out/$OUTPUT_NAME.tmp"
      qemu-img check "/out/$OUTPUT_NAME.tmp" >/dev/null
      qemu-img info "/out/$OUTPUT_NAME.tmp" | sed -n "1,4p"
      # The container has no boot packages. Remove them through APK so its
      # installed inventory matches its files, without changing the disk.
      mount -o loop root.img /mnt/root
      apk --root /mnt/root --no-scripts --network=no --cache=no \
        --repositories-file /dev/null del fortis-linux fortis-limine >/dev/null
    fi
    tar -C /mnt/root --numeric-owner --exclude=./boot --exclude=./lib/modules --exclude=./usr/lib/modules \
      -cf "/out/$OUTPUT_NAME.rootfs.tar" .
    if [ "$DIRECT_ROOTFS" = no ]; then
      umount /mnt/root
      trap - EXIT
    fi
  '
if [ "$direct_rootfs" = yes ]; then
  # The installer already verified this exact inventory against the signed index.
  awk -F '\t' '
    BEGIN { OFS="\t"; print "package", "version", "build_source", "vendor_sha256", "vendor_url" }
    FILENAME == ARGV[1] { digest[$1,$2]=$3; url[$1,$2]=$4; next }
    ($1,$2) in url { print $1, $2, "alpine", digest[$1,$2], url[$1,$2]; next }
    { print $1, $2, "fortis", "-", "-" }
  ' "$image_dir/package-locks/$architecture.vendor.tsv" "$lock" > "$output_dir/$output_name.sources.tsv"
fi
if [ "$2" = yes ]; then
  verify_kernel
  if [ "$direct_rootfs" = yes ]; then
    disk=$work/boot/release.qcow2
  else
    docker run --rm --privileged --network none \
      -v "$image_dir/kernel/install-kernel.sh:/install-kernel.sh:ro" \
      -v "$output_dir/$output_name.tmp:/original.qcow2:ro" \
      -v "$work/boot:/boot-artifacts:ro" -v "$work:/out" \
      "$disk_tools" /install-kernel.sh /original.qcow2 /boot-artifacts/kernel /out/release.qcow2 /boot-artifacts/limine
    disk=$work/release.qcow2
  fi
  # Only expose the final release name and checksum after installing the kernel.
  mv "$disk" "$output_dir/$output_name"
  rm -f -- "$output_dir/$output_name.tmp"
  (cd "$output_dir" && printf '%s  %s\n' "$(digest "$output_name")" "$output_name" > "$output_name.sha256")
  echo "Disk image: $output_dir/$output_name"
  if [ "$direct_rootfs" = yes ]; then return; fi
fi
rootfs=$output_dir/$output_name.rootfs.tar
docker import --platform "$platform" \
  --change 'ENTRYPOINT ["/usr/libexec/fortis/container-start.sh"]' \
  --change 'VOLUME /var/lib/fortis' --change 'EXPOSE 80 443' --change 'STOPSIGNAL SIGTERM' \
  --change "LABEL io.fortisnet.image.commit=$commit" \
  --change "LABEL org.opencontainers.image.revision=$commit" \
  --change "LABEL io.fortisnet.image.tag=$container_tag" \
  --change "LABEL io.fortisnet.image.modified=$modified" \
  "$rootfs" "$container_tag" >/dev/null
unlink "$rootfs"
docker save "$container_tag" | gzip > "$output_dir/$container_name.tmp"
mv "$output_dir/$container_name.tmp" "$output_dir/$container_name"
(cd "$output_dir" && printf '%s  %s\n' "$(digest "$container_name")" "$container_name" > "$container_name.sha256")
echo "Container image: $output_dir/$container_name (also loaded here as $container_tag)"
}

if [ "$direct_rootfs" = yes ]; then
  if [ "$direct_vm" = yes ]; then build_one x86_64 yes; fi
  build_one x86_64 no
else
  build_one x86_64 yes
fi
build_one aarch64 no
