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
# The x86 disk boots our pinned Linux build. FORTIS_KERNEL_ARTIFACTS can
# supply kernel build outputs
# produced by CI. The build verifies their checksums and source and config pins.
#
# The userspace packages are Alpine's newest at the time of the build: their versions
# are not pinned in this repository. What an image holds is recorded with it,
# in its SBOM. docs/next-steps.md says why, and what replaces this.
#
# Unlike the boot check image, these add packages, so the root filesystem is
# mounted while it is built: the build container runs privileged for that.
# Nothing from the image is executed.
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

output_dir=${FORTIS_IMAGE_DIR:-$image_dir/../dist/image}
base_url=https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/cloud
base_sha512_x86_64=82908bad6166949b41be00264c1990952c0df0e746a71d6051e9f8a6dadae56cac505f54fcf61b38db9c32d32face832c7cc9879e44bb935ff804fdc5741d93a
base_sha512_aarch64=0476de642495fd3a328c79284bfd8389410a12975562862fe2d21931adb5a71b0622b117208d2799fafafdfc442a5a5765f09d970e373b19219e39cd1c8ae678
tools_image=alpine@sha256:71e9b7bae160ba167fa17414401b94cbcdaf3c32feeab9298bd794a2a0614c35

# Named after its commit and carrying it inside, like every image (README.md).
commit=$(git -C "$image_dir" rev-parse HEAD 2>/dev/null || echo unknown)
case "$commit" in unknown) short=unknown ;; *) short=$(printf '%s' "$commit" | cut -c1-12) ;; esac
modified=no
if [ "$commit" = unknown ] || [ -n "$(git -C "$image_dir" status --porcelain -- "$image_dir/.." 2>/dev/null)" ]; then
  modified=yes
  short=$short-modified
fi
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
digest() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d ' ' -f 1; else shasum -a 256 "$1" | cut -d ' ' -f 1; fi; }

command -v docker >/dev/null || { echo 'Docker is required.' >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo 'Docker daemon is unavailable.' >&2; exit 1; }
mkdir -p "$output_dir"
output_dir=$(CDPATH='' cd -- "$output_dir" && pwd)

kernel_work=$(mktemp -d "$output_dir/.release-kernel.XXXXXXXX")
trap 'rm -rf -- "$kernel_work"' EXIT
trap 'exit 1' HUP INT TERM
if [ -n "${FORTIS_KERNEL_ARTIFACTS:-}" ]; then
  kernel_artifacts=$(CDPATH='' cd -- "$FORTIS_KERNEL_ARTIFACTS" && pwd)
else
  toolchain=$(docker build -q - < "$image_dir/kernel/Dockerfile")
  kernel_artifacts=$kernel_work/artifacts
  "$image_dir/kernel/build-kernel.sh" "$toolchain" "$kernel_artifacts"
fi
kernel_pin=$(cd "$root_dir" && PYTHONDONTWRITEBYTECODE=1 python3 -c '
from pathlib import Path
from tools.fetch_sources import load_sources
pin = load_sources(Path("image/sources.json"))["linux"]
print(pin["version"], pin["sha256"])
')
kernel_version=${kernel_pin% *}
kernel_release=$(cat "$kernel_artifacts/kernel.release")
case "$kernel_release" in
  "$kernel_version"|"$kernel_version"-*) ;;
  *) echo "Kernel release $kernel_release does not match the Linux pin $kernel_version" >&2; exit 1 ;;
esac
if [ "$(field source_sha256 "$kernel_artifacts/kernel.provenance")" != "${kernel_pin#* }" ] ||
   [ "$(field config_sha256 "$kernel_artifacts/kernel.provenance")" != "$(digest "$image_dir/kernel/config.x86_64")" ]; then
  echo "Kernel artifacts do not match the pinned source and configuration" >&2
  exit 1
fi
kernel_disk_tools=$(docker build -q - < "$image_dir/kernel/Dockerfile.disk")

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

docker run --rm --privileged \
  -v "$output_dir:/out" \
  -v "$image_dir:/image:ro" \
  -v "$node_release/$architecture:/node-release:ro" \
  -v "$public_key:/release-public.pem:ro" \
  -v "$orchestrator/$architecture:/orchestrator:ro" \
  -e "BASE_NAME=$base_name" -e "OUTPUT_NAME=$output_name" -e "ARCHITECTURE=$architecture" -e "DISK=$2" \
  -e "IMAGE_COMMIT=$commit" -e "IMAGE_MODIFIED=$modified" -e "IMAGE_BUILT=$built" \
  -e "IMAGE_TAG=$container_tag" \
  -e "ORCHESTRATOR_VERSION=$(field version "$orchestrator/$architecture/controller.manifest")" \
  -e "ORCHESTRATOR_SHA256=$(digest "$orchestrator/$architecture/native-controller")" \
  -e "KEYD_SHA256=$(digest "$orchestrator/$architecture/fortis-keyd")" \
  -e "NODE_VERSION=$(field version "$node_release/$architecture/manifest")" \
  -e "NODE_SHA256=$(field sha256 "$node_release/$architecture/manifest")" \
  -e "NODE_SOURCE_COMMIT=$(field source_commit "$node_release/$architecture/manifest")" \
  -e "KEY_SHA256=$(digest "$public_key")" \
  "$tools_image" sh -euc '
    apk add --no-cache qemu-img e2fsprogs-extra sfdisk python3 zerofree >/dev/null
    cd /tmp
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

    # Packages. The image is told what to keep by its own package manager,
    # working on the mounted files; no script from any package is run.
    root="apk --root /mnt/root --no-scripts --no-cache"
    # Security fixes Alpine has published since the base image was made.
    # Keep the base bootloader. The release kernel is installed separately,
    # without package scripts.
    held=$(sed -n "s/^P://p" /mnt/root/lib/apk/db/installed | grep -E "^(linux-|limine-|mkinitfs$)" | tr "\n" " ")
    $root upgrade --ignore $held >/dev/null
    # Node OS owns the interface. Block the automatic Alpine ifupdown hook.
    $root add crun nftables openssh-server wireguard-tools-wg "!ifupdown-ng-wireguard" >/dev/null
    $root del $(sed -n "s/^\([a-z0-9+._-]*\).*/\1/p" /image/packages.remove | grep -v "^+" | grep -v "^$") >/dev/null
    [ "$(cat /mnt/root/etc/apk/arch)" = "$ARCHITECTURE" ] || { echo "Base image is not $ARCHITECTURE" >&2; exit 1; }
    # Reasons: the base, what the host adds, and what differs on this
    # architecture ("-name" there takes a package of the base list out).
    cat /image/packages.why /image/packages.host.why > why.all
    if [ -f "/image/packages.$ARCHITECTURE.why" ]; then
      sed -n "s/^-//p" "/image/packages.$ARCHITECTURE.why" > absent
      if [ "$DISK" = yes ]; then
        # These packages served the Alpine kernel. Its boot files live on
        # the unmounted ESP and are removed by install-kernel.sh.
        xargs $root del < absent >/dev/null
        rm -f /mnt/root/etc/runlevels/boot/modules /mnt/root/etc/runlevels/sysinit/hwdrivers
        # Tiny Cloud expects root device names from the Alpine initramfs.
        # Use sysfs to find the actual root device on a direct-boot disk.
        printf "\nSKIP_INIT_ACTIONS=expand_root\n" >> /mnt/root/etc/tiny-cloud.conf
        install -m 755 /image/files/fortis-grow-root.openrc /mnt/root/etc/init.d/fortis-grow-root
        ln -s /etc/init.d/fortis-grow-root /mnt/root/etc/runlevels/boot/fortis-grow-root
      fi
      awk -F"\t" "NR==FNR {absent[\$1]=1; next} !(\$1 in absent)" absent why.all > why
      grep -v "^-" "/image/packages.$ARCHITECTURE.why" >> why
    else
      cp why.all why
    fi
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
    install -m 755 /image/files/fortis-native.openrc /mnt/root/etc/init.d/fortis-native
    install -m 644 /image/files/nftables.nft /mnt/root/etc/nftables.nft
    install -d -m 755 /mnt/root/etc/fortis/firewall.d
    install -m 644 /image/files/firewall-enforce.nft /image/files/firewall-observe.nft /mnt/root/usr/share/fortis/
    install -m 600 /image/files/sshd-fortis.conf /mnt/root/etc/ssh/sshd_config.d/10-fortis.conf
    ln -sf /etc/init.d/nftables /mnt/root/etc/runlevels/boot/nftables
    ln -sf /etc/init.d/fortis-native /mnt/root/etc/runlevels/default/fortis-native
    printf "image=fortis-node-os\narchitecture=%s\ncommit=%s\nmodified=%s\nbuilt=%s\nbase=%s\nimage_tag=%s\norchestrator=%s\norchestrator_sha256=%s\nkeyd_sha256=%s\nnode=%s\nnode_sha256=%s\nnode_source_commit=%s\nrelease_key_sha256=%s\n" \
      "$ARCHITECTURE" "$IMAGE_COMMIT" "$IMAGE_MODIFIED" "$IMAGE_BUILT" "${BASE_NAME%.qcow2}" "$IMAGE_TAG" \
      "$ORCHESTRATOR_VERSION" "$ORCHESTRATOR_SHA256" "$KEYD_SHA256" "$NODE_VERSION" "$NODE_SHA256" \
      "${NODE_SOURCE_COMMIT:-unknown}" "$KEY_SHA256" > /mnt/root/etc/fortis-image
    chmod 644 /mnt/root/etc/fortis-image
    for path in /usr/bin/crun /usr/bin/wg /usr/sbin/nft /usr/sbin/sshd /usr/libexec/fortis/native-controller \
      /usr/libexec/fortis/fortis-keyd /usr/sbin/fortis \
      /usr/share/fortis/node-release/fortis-node /etc/runlevels/default/fortis-native /etc/runlevels/boot/nftables; do
      [ -e "/mnt/root$path" ] || [ -L "/mnt/root$path" ] || { echo "Missing $path in image" >&2; exit 1; }
    done
    df -m /mnt/root | tail -n 1
    # The second packaging: the same files, for a container runtime.
    tar -C /mnt/root --numeric-owner --exclude=./boot --exclude=./lib/modules -cf "/out/$OUTPUT_NAME.rootfs.tar" .
    umount /mnt/root
    trap - EXIT
    [ "$DISK" = yes ] || exit 0
    e2fsck -fy root.img >/dev/null
    zerofree root.img
    dd if=root.img of=disk.raw bs=512 seek="$start" conv=notrunc status=none
    qemu-img convert -O qcow2 -c disk.raw "/out/$OUTPUT_NAME.tmp"
    qemu-img check "/out/$OUTPUT_NAME.tmp" >/dev/null
    qemu-img info "/out/$OUTPUT_NAME.tmp" | sed -n "1,4p"
  '
if [ "$2" = yes ]; then
  docker run --rm --privileged --network none \
    -v "$image_dir/kernel/install-kernel.sh:/install-kernel.sh:ro" \
    -v "$output_dir/$output_name.tmp:/original.qcow2:ro" \
    -v "$kernel_artifacts:/kernel:ro" -v "$kernel_work:/out" \
    "$kernel_disk_tools" /install-kernel.sh /original.qcow2 /kernel /out/release.qcow2
  # Only expose the final release name and checksum after installing the kernel.
  mv "$kernel_work/release.qcow2" "$output_dir/$output_name"
  rm -f -- "$output_dir/$output_name.tmp"
  (cd "$output_dir" && printf '%s  %s\n' "$(digest "$output_name")" "$output_name" > "$output_name.sha256")
  echo "Disk image: $output_dir/$output_name"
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

build_one x86_64 yes
build_one aarch64 no
