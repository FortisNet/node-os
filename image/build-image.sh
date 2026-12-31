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
# Container roots are built directly for both architectures. The x86_64 VM
# adds the Linux kernel, Limine and its own GPT and EFI partitions.
#
# The default uses profile-specific signed root archives and verifies their
# locked inventories with networking disabled. Fortis owns partitioning and
# first-boot configuration. FORTIS_KERNEL_ARTIFACTS optionally supplies an
# independent kernel build for comparison.
#
# Set FORTIS_DIRECT_ROOTFS=1 on its own to build only the containers. FORTIS_DIRECT_VM=1 builds the same containers
# plus a fresh x86_64 VM disk. Set FORTIS_VM_INIT=1 to use Fortis process 1
# in the direct VM, or FORTIS_VM_PROVISION=1 to add Fortis first boot.
# FORTIS_VM_STATE_VOLUME=1 also requires a dedicated ext4 state volume.
# FORTIS_VM_NO_APK=1 selects the state-volume VM and containers without on-host APK.
# FORTIS_VM_SINGLE_DISK=1 keeps APK-free VM state on the root disk instead.
# FORTIS_VM_BUSYBOX=1 selects the reduced BusyBox from the signed snapshot.
# With no profile flags, build the APK-free single-disk image with reduced BusyBox.
# FORTISWIRE_PACKAGE and FORTISWIRE_MANIFEST_SHA256 together add a signed
# gateway only to the x86_64 VM. It remains disabled until provisioned.
# FORTIS_RUNTIME_SNAPSHOT points to a local signed candidate for APK-free
# qualification. Builds from it are marked as modified. In this mode only,
# FORTIS_RUNTIME_ARCH can narrow a build to aarch64 or x86_64.
#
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

# Decide at image build time. Never infer a new identity from a missing disk.
containers_only=no
if [ -z "${FORTIS_DIRECT_VM+x}${FORTIS_VM_INIT+x}${FORTIS_VM_PROVISION+x}${FORTIS_VM_STATE_VOLUME+x}${FORTIS_VM_NO_APK+x}" ]; then
  FORTIS_VM_NO_APK=1
  if [ "${FORTIS_DIRECT_ROOTFS:-0}" = 1 ]; then
    containers_only=yes
  else
    FORTIS_VM_BUSYBOX=1
    FORTIS_VM_SINGLE_DISK=${FORTIS_VM_SINGLE_DISK:-1}
  fi
fi

case "${FORTIS_DIRECT_ROOTFS:-0}" in
  0) : ;;
  1) : ;;
  *) echo 'FORTIS_DIRECT_ROOTFS must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_DIRECT_VM:-0}" in
  0) direct_vm=no ;;
  1) direct_vm=yes ;;
  *) echo 'FORTIS_DIRECT_VM must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_INIT:-0}" in
  0) vm_init=no ;;
  1) vm_init=yes; direct_vm=yes ;;
  *) echo 'FORTIS_VM_INIT must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_PROVISION:-0}" in
  0) vm_provision=no ;;
  1) vm_provision=yes; vm_init=yes; direct_vm=yes ;;
  *) echo 'FORTIS_VM_PROVISION must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_STATE_VOLUME:-0}" in
  0) vm_state_volume=no ;;
  1) vm_state_volume=yes; vm_provision=yes; vm_init=yes; direct_vm=yes ;;
  *) echo 'FORTIS_VM_STATE_VOLUME must be 0 or 1.' >&2; exit 2 ;;
esac
case "${FORTIS_VM_NO_APK:-0}" in
  0) vm_no_apk=no ;;
  1) vm_no_apk=yes; vm_state_volume=yes; vm_provision=yes; vm_init=yes; direct_vm=yes ;;
  *) echo 'FORTIS_VM_NO_APK must be 0 or 1.' >&2; exit 2 ;;
esac
if [ "$direct_vm" = no ] && [ "${FORTIS_DIRECT_ROOTFS:-0}" != 1 ]; then
  echo 'Choose a direct VM profile or set FORTIS_DIRECT_ROOTFS=1 for containers.' >&2
  exit 2
fi
case "${FORTIS_VM_SINGLE_DISK:-0}" in
  0) : ;;
  1)
    if [ "$vm_no_apk" != yes ] || [ "${FORTIS_VM_STATE_VOLUME:-0}" = 1 ] || [ "$containers_only" = yes ]; then
      echo 'Single-disk requires an APK-free VM without an explicit state volume.' >&2
      exit 2
    fi
    vm_state_volume=no
    ;;
  *) echo 'FORTIS_VM_SINGLE_DISK must be 0 or 1.' >&2; exit 2 ;;
esac
if [ "$containers_only" = yes ]; then
  direct_vm=no
  vm_init=no
  vm_provision=no
  vm_state_volume=no
fi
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
snapshot_pin=$image_dir/apk-snapshot.conf
package_locks=$image_dir/package-locks
apk_public_key=$image_dir/apk-repository-public.pem
apk_legacy_keys=$image_dir/apk-vendor-keys
if [ "$vm_no_apk" = yes ]; then
  snapshot_pin=$image_dir/apk-runtime-snapshot.conf
  package_locks=$package_locks/runtime
fi
snapshot_url=$(field url "$snapshot_pin")
runtime_snapshot=${FORTIS_RUNTIME_SNAPSHOT:-}
root_pin=$image_dir/runtime-rootfs.conf
root_url=
if [ "$vm_no_apk" = yes ] && [ -z "$runtime_snapshot" ]; then
  root_url=$(field url "$root_pin")
  case "$root_url" in
    https://*/) ;;
    *) echo 'Runtime root requires an HTTPS base URL ending in /.' >&2; exit 2 ;;
  esac
fi
build_architectures="x86_64 aarch64"
if [ -n "${FORTIS_RUNTIME_ARCH:-}" ]; then
  case "$FORTIS_RUNTIME_ARCH:$runtime_snapshot" in
    x86_64:?*|aarch64:?*) build_architectures=$FORTIS_RUNTIME_ARCH ;;
    *) echo 'FORTIS_RUNTIME_ARCH requires a local snapshot and x86_64 or aarch64.' >&2; exit 2 ;;
  esac
fi
if [ -n "$runtime_snapshot" ]; then
  [ "$vm_no_apk" = yes ] || { echo 'A runtime candidate requires FORTIS_VM_NO_APK=1.' >&2; exit 2; }
  runtime_snapshot=$(CDPATH='' cd -- "$runtime_snapshot" && pwd)
  apk_public_key=$runtime_snapshot/project.pub
  apk_legacy_keys=$runtime_snapshot/legacy-keys
  snapshot_url=local-signed-runtime-candidate
  if [ ! -f "$apk_public_key" ] || [ ! -d "$apk_legacy_keys" ]; then
    echo 'The runtime candidate signing keys are missing.' >&2
    exit 2
  fi
  for architecture in $build_architectures; do
    if [ ! -s "$runtime_snapshot/$architecture.tsv" ] || [ ! -s "$runtime_snapshot/$architecture/Packages.adb" ]; then
      echo "The runtime candidate is missing the $architecture lock or index." >&2
      exit 2
    fi
  done
fi

# Named after its commit and carrying it inside, like every image (README.md).
commit=unknown
checkout=$(git -C "$root_dir" rev-parse --show-toplevel 2>/dev/null || true)
if [ "$checkout" = "$root_dir" ]; then
  commit=$(git -C "$root_dir" rev-parse HEAD 2>/dev/null || echo unknown)
fi
case "$commit" in unknown) short=unknown ;; *) short=$(printf '%s' "$commit" | cut -c1-12) ;; esac
modified=no
if [ "$commit" = unknown ] || [ -n "$runtime_snapshot" ] ||
  [ -n "$(git -C "$root_dir" status --porcelain 2>/dev/null)" ]; then
  modified=yes
  short=$short-modified
fi
short=$short-direct
if [ "$vm_init" = yes ]; then short=$short-init; fi
if [ "$vm_provision" = yes ]; then short=$short-provision; fi
if [ "$vm_state_volume" = yes ]; then short=$short-state; fi
if [ "${FORTIS_VM_SINGLE_DISK:-0}" = 1 ]; then short=$short-single; fi
if [ "$vm_no_apk" = yes ]; then short=$short-no-apk; fi
if [ "$vm_busybox" = yes ]; then short=$short-busybox-vm; fi
if [ -n "$runtime_snapshot" ]; then short=$short-runtime-candidate; fi
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
digest() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d ' ' -f 1; else shasum -a 256 "$1" | cut -d ' ' -f 1; fi; }

command -v docker >/dev/null || { echo 'Docker is required.' >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo 'Docker daemon is unavailable.' >&2; exit 1; }
mkdir -p "$output_dir"
output_dir=$(CDPATH='' cd -- "$output_dir" && pwd)

work=$(mktemp -d "$output_dir/.image-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
# Limine's BIOS installer executes on the build host. A container-only ARM64
# candidate can use the native disk tools without x86 emulation.
tool_platform=linux/amd64
if [ "$build_architectures" = aarch64 ]; then tool_platform=linux/arm64; fi
disk_dockerfile=$image_dir/kernel/Dockerfile.disk
if [ -n "$root_url" ]; then disk_dockerfile=$image_dir/kernel/Dockerfile.root-disk; fi
# The signed test host provides the root archive tools, but not APK v3.
if [ -n "${FORTIS_CI_AMD64:-}" ] && [ "$tool_platform" = linux/amd64 ] && [ -n "$root_url" ]; then
  disk_tools=$FORTIS_CI_AMD64
else
  disk_tools=$(docker build --platform "$tool_platform" -q - < "$disk_dockerfile")
fi
mkdir -p "$work/boot/kernel" "$work/boot/limine"
if [ -n "${FORTISWIRE_PACKAGE:-}${FORTISWIRE_MANIFEST_SHA256:-}" ]; then
  if [ "$vm_init" != yes ] || [ "$containers_only" != no ] || [ "$build_architectures" = aarch64 ]; then
    echo 'FortisWire requires the x86_64 direct-init VM profile.' >&2
    exit 2
  fi
  python3 -B "$image_dir/stage-fortiswire.py" "${FORTISWIRE_PACKAGE:?}" \
    "$work/boot/fortiswire" "${FORTISWIRE_MANIFEST_SHA256:?}"
fi

if [ "$vm_init" = yes ] && [ "$build_architectures" != aarch64 ]; then
  init_tools=${FORTIS_CI_AMD64:-$(docker build --platform linux/amd64 -q - < "$image_dir/kernel/Dockerfile.init")}
  docker run --rm --platform linux/amd64 --network none \
    -v "$image_dir/kernel:/src:ro" -v "$root_dir/lib:/lib-src:ro" -v "$work/boot:/out" \
    -v "$root_dir/tools/fortiswire/discovery:/gateway-src:ro" \
    -e "FORTIS_PROVISION=$vm_provision" "$init_tools" sh -ec '
      g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -Os -static-pie \
        -fstack-protector-strong -Wl,-z,relro,-z,now -s /src/fortis-init.cpp -o /out/fortis-init
      if readelf -l /out/fortis-init | grep -q INTERP; then exit 1; fi
      if [ -d /out/fortiswire ]; then
        # Operator tools beside the gateway: health receipts and capacity steps.
        for program in receipt:fortis-receipt channel-guard:channel-guard; do
          g++ -std=c++23 -Wall -Wextra -Werror -Os -static-pie \
            -fstack-protector-strong -Wl,-z,relro,-z,now -s "/gateway-src/${program%:*}.cpp" -o "/out/${program#*:}"
          if readelf -l "/out/${program#*:}" | grep -q INTERP; then exit 1; fi
          "/out/${program#*:}" --self-test
        done
      fi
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
  # Check the embedded FortisWire sources even without a CI comparison kernel.
  python3 -B "$root_dir/tools/ci_build.py" verify-kernel "$packaged" >/dev/null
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
case "$architecture" in
  x86_64) platform=linux/amd64 ;;
  aarch64) platform=linux/arm64 ;;
esac
# Reuse the checked x86 library for the VM and container in this build only.
if [ ! -d "$work/libaegis-$architecture" ]; then
  sh "$image_dir/libaegis/build.sh" "$architecture" "$work/libaegis-$architecture"
fi
output_name=fortis-node-os-$architecture-$short.qcow2
if [ "$2" = yes ] && [ -n "${FORTISWIRE_PACKAGE:-}" ]; then
  output_name=fortis-node-os-$architecture-$short-fortiswire-$(printf %.12s "$FORTISWIRE_MANIFEST_SHA256").qcow2
fi
container_name=fortis-node-os-$architecture-$short.docker.tar.gz
container_tag=fortis-node-os:$short-$architecture
if [ "$2" = no ]; then output_name=${container_name%.docker.tar.gz}.container; fi

index_sha256=$(field "${architecture}_index_sha256" "$snapshot_pin")
lock=$package_locks/$architecture.tsv
if [ -n "$runtime_snapshot" ]; then
  lock=$runtime_snapshot/$architecture.tsv
  index_sha256=$(digest "$runtime_snapshot/$architecture/Packages.adb")
fi
container_only=no
use_host_no_apk=no
use_vm_init=no
use_vm_provision=no
use_vm_state_volume=no
use_vm_no_apk=no
use_vm_busybox=no
if [ "$2" = no ]; then
  container_only=yes
  profile_lock=$work/$architecture.container.tsv
  container_packages=$image_dir/packages.container
  use_host_no_apk=$vm_no_apk
  if [ "$use_host_no_apk" = yes ]; then
    container_packages=$work/$architecture.container.names
    awk 'NR==FNR { omitted[$1]=1; next } !($1 in omitted) && $0 !~ /^#/' \
      "$image_dir/packages.no-apk.remove" "$image_dir/packages.container" > "$container_packages"
  fi
  "$image_dir/select-package-lock.sh" "$container_packages" "$lock" > "$profile_lock"
  lock=$profile_lock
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
  vm_versions=$package_locks/busybox-vm.tsv
  if [ -n "$runtime_snapshot" ]; then
    vm_versions=$runtime_snapshot/busybox-vm.tsv
    [ -s "$vm_versions" ] || { echo 'The candidate is missing the reduced BusyBox lock.' >&2; exit 2; }
  fi
  awk -F '\t' '
    NR==FNR { version[$1]=$2; next }
    $1 in version { print $1 "\t" version[$1]; delete version[$1]; next }
    { print }
    END { if (length(version)) exit 1 }
  ' "$vm_versions" "$lock" > "$vm_lock"
  lock=$vm_lock
  # The container still uses the standard BusyBox package revision.
  snapshot=$snapshot-vm
fi
if [ "$vm_no_apk" = yes ]; then
  # Whole-image maintenance uses only Fortis-built packages.
  awk -F '\t' '
    FILENAME == ARGV[1] { inherited[$1,$2]=1; next }
    ($1,$2) in inherited {
      print "Inherited Alpine package in runtime candidate: " $1 " " $2 > "/dev/stderr"
      failed=1
    }
    END { exit failed }
  ' "$image_dir/package-locks/$architecture.vendor.tsv" "$lock"
fi
root_artifact=
root_sha=
if [ -n "$root_url" ]; then
  profile=container
  if [ "$2" = yes ]; then
    profile=vm
    if [ "$use_vm_busybox" = yes ]; then profile=vm-reduced; fi
  fi
  snapshot=$work/$architecture-$profile
  mkdir "$snapshot"
  root_artifact=$profile.rootfs.tar.gz
  root_sha=$(field "${architecture}_${profile}_sha256" "$root_pin")
  for filename in "$root_artifact" "$root_artifact.sig"; do
    curl --proto '=https' --connect-timeout 15 --max-time 120 --retry 2 -fsS \
      "${root_url}$architecture/$filename" -o "$snapshot/$filename"
  done
  [ "$(digest "$snapshot/$root_artifact")" = "$root_sha" ] ||
    { echo "Runtime root digest mismatch: $architecture/$profile" >&2; exit 1; }
elif [ -n "$runtime_snapshot" ]; then
  snapshot=$runtime_snapshot
elif [ ! -d "$snapshot" ]; then
  stage_lock=$lock
  if [ "$2" = yes ] && [ "$use_host_no_apk" = no ]; then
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

if [ "$vm_no_apk" = yes ] && [ -z "$runtime_snapshot" ]; then
  apk_legacy_keys=$work/fortis-only-keys
  mkdir -p "$apk_legacy_keys"
fi
docker run --rm --platform "$tool_platform" --network none \
  -v "$work/libaegis-$architecture:/aegis:ro" \
  -v "$snapshot:/snapshot:ro" \
  -v "$lock:/image.lock:ro" \
  -v "$apk_public_key:/apk-project.pub:ro" \
  -v "$apk_legacy_keys:/apk-legacy-keys:ro" \
  -v "$work/boot:/boot-artifacts" \
  -v "$output_dir:/out" \
  -v "$image_dir:/image:ro" \
  -v "$node_release/$architecture:/node-release:ro" \
  -v "$public_key:/release-public.pem:ro" \
  -v "$orchestrator/$architecture:/orchestrator:ro" \
  -e "OUTPUT_NAME=$output_name" -e "ARCHITECTURE=$architecture" -e "DISK=$2" \
  -e "CONTAINER_ONLY=$container_only" -e "USE_VM_INIT=$use_vm_init" -e "USE_VM_PROVISION=$use_vm_provision" \
  -e "USE_VM_STATE_VOLUME=$use_vm_state_volume" -e "USE_VM_NO_APK=$use_vm_no_apk" -e "USE_VM_BUSYBOX=$use_vm_busybox" \
  -e "USE_HOST_NO_APK=$use_host_no_apk" \
  -e "IMAGE_COMMIT=$commit" -e "IMAGE_MODIFIED=$modified" -e "IMAGE_BUILT=$built" \
  -e "IMAGE_TAG=$container_tag" -e "SNAPSHOT_URL=$snapshot_url" -e "INDEX_SHA256=$index_sha256" \
  -e "ROOT_ARTIFACT=$root_artifact" -e "ROOT_URL=$root_url" -e "ROOT_SHA=$root_sha" \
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
    mkdir /mnt/root
    base=signed-apk-root
    if [ -n "$ROOT_ARTIFACT" ]; then
      archive=/snapshot/$ROOT_ARTIFACT
      printf "%s  %s\n" "$ROOT_SHA" "$archive" | sha256sum -c -
      openssl dgst -sha256 -verify /apk-project.pub -signature "$archive.sig" "$archive"
      tar --extract --gzip --file "$archive" --directory /mnt/root --numeric-owner --same-owner --same-permissions --xattrs --xattrs-include="*"
      awk -F : "/^P:/ { name=\$2 } /^V:/ { print name \"\t\" \$2 }" /mnt/root/lib/apk/db/installed | LC_ALL=C sort > installed.tsv
      LC_ALL=C sort "$lock" > locked.tsv
      cmp -s locked.tsv installed.tsv || { echo "Runtime archive inventory differs from the lock." >&2; exit 1; }
      base=signed-fortis-root
    else
      set -- /snapshot /apk-project.pub "$ARCHITECTURE" "$lock" /mnt/root
      for key in /apk-legacy-keys/*.pub; do
        if [ -f "$key" ]; then set -- "$@" /apk-legacy-keys; fi
        break
      done
      /image/install-signed-root.sh "$@"
    fi
    if [ "$CONTAINER_ONLY" = yes ] || [ "$USE_VM_PROVISION" = yes ]; then
      /image/prepare-fortis-layout.sh /mnt/root
    fi
    use_openrc=no
    if [ "$DISK" = yes ] && [ "$USE_VM_INIT" = no ]; then use_openrc=yes; fi
    /image/prepare-image-root.sh /mnt/root "$ARCHITECTURE" "$use_openrc"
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
      install -d -m 755 /mnt/root/usr/libexec/fortis
      install -m 755 /image/files/grow-root.sh /mnt/root/usr/libexec/fortis/grow-root.sh
      if [ "$USE_VM_INIT" = yes ]; then
        install -m 755 /boot-artifacts/fortis-init /image/files/vm-start.sh /mnt/root/usr/libexec/fortis/
        if [ -f /boot-artifacts/fortiswire/fortiswired ]; then
          install -m 755 /boot-artifacts/fortis-receipt /mnt/root/usr/libexec/fortis/
          install -m 700 /boot-artifacts/channel-guard /mnt/root/usr/libexec/fortis/
          # Packages signed before the agent became part of them have none.
          if [ -f /boot-artifacts/fortiswire/fortis-register ]; then
            install -m 755 /boot-artifacts/fortiswire/fortis-register /mnt/root/usr/libexec/fortis/
          fi
          install -m 755 /boot-artifacts/fortiswire/fortiswired /mnt/root/usr/libexec/fortis/
          install -d -m 755 /mnt/root/usr/share/fortis/fortiswire
          # The signed manifest, with every notice and revision in the package.
          for file in /boot-artifacts/fortiswire/*; do
            case "$file" in */fortiswired | */fortis-register) continue ;; esac
            install -m 644 "$file" /mnt/root/usr/share/fortis/fortiswire/
          done
        fi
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
    for path in /usr/bin/wg /usr/bin/wg-quick /usr/bin/ssh /usr/bin/sgdisk /usr/share/zoneinfo/UTC; do
      [ ! -e "/mnt/root$path" ] || { echo "$path is still in the image" >&2; exit 1; }
    done

    # The orchestrator, the one key it trusts, and one node release.
    install -d -m 755 /mnt/root/usr/libexec/fortis /mnt/root/usr/share/fortis /mnt/root/usr/share/fortis/node-release
    install -m 755 /orchestrator/native-controller /orchestrator/fortis-keyd /image/files/manage-native-node.sh \
      /image/files/run-native-service.sh /mnt/root/usr/libexec/fortis/
    if [ -x /mnt/root/usr/libexec/fortis/fortiswired ]; then
      # One pinned crypto implementation, no second copy on disk.
      ln /mnt/root/usr/libexec/fortis/native-controller /mnt/root/usr/libexec/fortis/certificate-guard
      ln /mnt/root/usr/libexec/fortis/native-controller /mnt/root/usr/libexec/fortis/gateway-guard
    fi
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
      "$ARCHITECTURE" "$IMAGE_COMMIT" "$IMAGE_MODIFIED" "$IMAGE_BUILT" "$base" "$IMAGE_TAG" \
      "$ORCHESTRATOR_VERSION" "$ORCHESTRATOR_SHA256" "$KEYD_SHA256" "$NODE_VERSION" "$NODE_SHA256" \
      "${NODE_SOURCE_COMMIT:-unknown}" "$KEY_SHA256" > /mnt/root/etc/fortis-image
    printf "apk_snapshot=%s\napk_index_sha256=%s\n" "$SNAPSHOT_URL" "$INDEX_SHA256" >> /mnt/root/etc/fortis-image
    if [ -n "$ROOT_ARTIFACT" ]; then
      printf "runtime_root=%s%s/%s\nruntime_root_sha256=%s\n" \
        "$ROOT_URL" "$ARCHITECTURE" "$ROOT_ARTIFACT" "$ROOT_SHA" >> /mnt/root/etc/fortis-image
    fi
    if [ "$CONTAINER_ONLY" = yes ] && [ "$USE_HOST_NO_APK" = yes ]; then
      printf "container_os_updates=image-replacement\n" >> /mnt/root/etc/fortis-image
    fi
    if [ -f /mnt/root/usr/share/fortis/fortiswire/SHA256SUMS ]; then
      manifest=$(sha256sum /mnt/root/usr/share/fortis/fortiswire/SHA256SUMS | cut -d" " -f1)
      printf "fortiswire_manifest_sha256=%s\n" "$manifest" >> /mnt/root/etc/fortis-image
    fi
    (cd /aegis && sha256sum -c SHA256SUMS)
    dest=/mnt/root/usr/lib/libaegis.so.0
    test ! -e "$dest" && test ! -L "$dest" || exit 1
    install -m 755 /aegis/libaegis.so.0 "$dest"
    install -d -m 755 /mnt/root/usr/share/fortis/libaegis
    install -m 644 /aegis/LICENSE /aegis/provenance /mnt/root/usr/share/fortis/libaegis/
    cmp /aegis/libaegis.so.0 "$dest"
    printf "libaegis_sha256=%s\n" "$(sha256sum "$dest" | cut -d" " -f1)" >> /mnt/root/etc/fortis-image
    chmod 644 /mnt/root/etc/fortis-image
    for path in /usr/bin/crun /usr/sbin/nft /usr/libexec/fortis/native-controller \
      /usr/libexec/fortis/fortis-keyd /usr/sbin/fortis \
      /usr/share/fortis/node-release/fortis-node; do
      [ -e "/mnt/root$path" ] || [ -L "/mnt/root$path" ] || { echo "Missing $path in image" >&2; exit 1; }
    done
    df -m /mnt/root | tail -n 1
    if [ "$DISK" = yes ]; then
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
    tar -C /mnt/root --numeric-owner --exclude=./boot --exclude=./lib/modules --exclude=./usr/lib/modules \
      -cf "/out/$OUTPUT_NAME.rootfs.tar" .
  '
  # The installer already verified this exact inventory against the signed index.
  awk -F '\t' '
    BEGIN { OFS="\t"; print "package", "version", "build_source", "vendor_sha256", "vendor_url" }
    FILENAME == ARGV[1] { digest[$1,$2]=$3; url[$1,$2]=$4; next }
    ($1,$2) in url { print $1, $2, "alpine", digest[$1,$2], url[$1,$2]; next }
    { print $1, $2, "fortis", "-", "-" }
  ' "$image_dir/package-locks/$architecture.vendor.tsv" "$lock" > "$output_dir/$output_name.sources.tsv"
if [ "$2" = yes ]; then
  verify_kernel
  disk=$work/boot/release.qcow2
  # Only expose the final release name and checksum after installing the kernel.
  mv "$disk" "$output_dir/$output_name"
  (cd "$output_dir" && printf '%s  %s\n' "$(digest "$output_name")" "$output_name" > "$output_name.sha256")
  echo "Disk image: $output_dir/$output_name"
  return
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

for target in $build_architectures; do
  if [ "$target" = x86_64 ] && [ "$direct_vm" = yes ]; then build_one "$target" yes; fi
  build_one "$target" no
done
