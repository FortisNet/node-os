#!/bin/sh
# Boot a Node OS disk through its own bootloader and check first boot over
# SSH. Read the disk without writing to it. Save serial and health reports
# in a new directory. Never contact a public certificate or release service.
set -eu

[ "$#" -eq 5 ] || {
  echo "Usage: $0 DISK.qcow2 EXPECTED_KERNEL bios|uefi virtio-blk|virtio-scsi|nvme NEW_REPORT_DIR" >&2
  exit 2
}
disk=$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd)/$(basename -- "$1")
kernel=$2 firmware=$3 bus=$4 report=$5
port=${FORTIS_BOOT_SSH_PORT:-22220}
limit=${FORTIS_BOOT_TIMEOUT:-240}
case "$port:$limit" in *[!0-9:]*) echo "Expected numeric port and timeout" >&2; exit 2 ;; esac
[ -f "$disk" ] || { echo "Missing disk: $disk" >&2; exit 2; }
case "$firmware" in bios|uefi) ;; *) exit 2 ;; esac
case "$bus" in virtio-blk|virtio-scsi|nvme) ;; *) exit 2 ;; esac
mkdir -- "$report"
report=$(CDPATH='' cd -- "$report" && pwd)
tmp=$(mktemp -d)
pid=
trap '
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
' EXIT
trap 'exit 1' HUP INT TERM

ssh-keygen -q -t ed25519 -N '' -f "$tmp/client"
{
  printf 'instance-id: fortis-qemu\nlocal-hostname: fortis-qemu\n'
  printf 'public-keys:\n  0:\n    openssh-key: %s\n' "$(cat "$tmp/client.pub")"
} > "$tmp/meta-data"
cat > "$tmp/user-data" <<'SETTINGS'
#fortis-settings
FORTIS_HTTPS_IP=10.0.2.15
FORTIS_NATIVE_RELEASE_STORE=
FORTIS_NATIVE_AUTO_UPDATE=0
FORTIS_NATIVE_HTTPS=0
FORTIS_HTTPS_CERT_DIR=
FORTIS_NATIVE_REQUIRE_CLOCK=0
SETTINGS
genisoimage -quiet -volid cidata -joliet -rock -output "$tmp/seed.iso" "$tmp/meta-data" "$tmp/user-data"

qemu-img create -q -f qcow2 -F qcow2 -b "$disk" "$tmp/boot.qcow2"
# Give first boot room to grow the root partition and pass its disk check.
qemu-img resize -q "$tmp/boot.qcow2" +1G
set -- -machine q35 -accel "${FORTIS_QEMU_ACCEL:-tcg}" -cpu "${FORTIS_QEMU_CPU:-max}" \
  -smp "${FORTIS_QEMU_SMP:-2}" -m 2048 -display none -monitor none -no-reboot \
  -serial "file:$report/serial.log" \
  -netdev "user,id=net,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=net \
  -drive "if=none,id=root,format=qcow2,file=$tmp/boot.qcow2"
case "$firmware" in
  uefi)
    code=${FORTIS_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
    vars=${FORTIS_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
    cp -- "$vars" "$tmp/vars.fd"
    set -- "$@" -drive "if=pflash,format=raw,readonly=on,file=$code" \
      -drive "if=pflash,format=raw,file=$tmp/vars.fd"
    ;;
esac
case "$bus" in
  virtio-blk) set -- "$@" -device virtio-blk-pci,drive=root,bootindex=1; root_pattern='/dev/vd[a-z][0-9]*' ;;
  virtio-scsi) set -- "$@" -device virtio-scsi-pci,id=scsi -device scsi-hd,drive=root,bus=scsi.0,bootindex=1
    root_pattern='/dev/sd[a-z][0-9]*' ;;
  nvme) set -- "$@" -device nvme,drive=root,serial=fortis-test,bootindex=1; root_pattern='/dev/nvme[0-9]*n[0-9]*p[0-9]*' ;;
esac
set -- "$@" -drive "if=none,id=seed,file=$tmp/seed.iso,format=raw,readonly=on" -device virtio-blk-pci,drive=seed
qemu-system-x86_64 "$@" >"$report/qemu.log" 2>&1 &
pid=$!

fail() {
  echo "$firmware/$bus: $1 (reports: $report)" >&2
  tail -n 25 "$report/serial.log" >&2 || true
  cat "$report/qemu.log" >&2
  exit 1
}
guest_probe() {
  timeout 10 ssh -F /dev/null -i "$tmp/client" -p "$port" \
    -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=2 \
    -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$tmp/known_hosts" \
    alpine@127.0.0.1 'doas sh -se' <<'GUEST'
printf 'kernel=%s\n' "$(uname -r)"
# A kernel-mounted root may appear as /dev/root in /proc/mounts. Resolve
# the mount's major:minor to the actual block device through sysfs.
root_device=$(awk '$5 == "/" { print $3 }' /proc/self/mountinfo)
partition=$(readlink -f "/sys/dev/block/$root_device")
printf 'root=/dev/%s\n' "${partition##*/}"
volume=${partition%/*}
partuuid=$(sfdisk --part-uuid "/dev/${volume##*/}" "$(cat "$partition/partition")")
if [ -e /var/lib/cloud/.fortis-root-grown ]; then printf 'root_growth=complete\n'; fi
printf 'root_tail_sectors=%s\n' "$(($(cat "$volume/size") - $(cat "$partition/start") - $(cat "$partition/size")))"
printf 'root_partuuid=%s\n' "$(printf '%s' "$partuuid" | tr A-F a-f)"
printf 'root_argument=%s\n' "$(tr ' ' '\n' </proc/cmdline | sed -n 's/^root=//p')"
printf 'fstab_root=%s\n' "$(awk '$2 == "/" { print $1 }' /etc/fstab)"
gzip -dc /proc/config.gz | grep -Ex '# CONFIG_(MODULES|BLK_DEV_INITRD) is not set'
if [ ! -e /proc/modules ]; then printf 'proc_modules=absent\n'; fi
if [ -r /boot/limine/limine.conf ] && [ -f /boot/vmlinuz-fortis ] &&
   ! grep -Eq '^[[:space:]]*module_path:' /boot/limine/limine.conf &&
   [ ! -e /boot/initramfs-virt ]; then
  printf 'boot_initramfs=absent\n'
fi
printf 'firmware=%s\n' "$(if [ -d /sys/firmware/efi ]; then echo uefi; else echo bios; fi)"
test -e /var/lib/cloud/.bootstrap-complete
printf 'cloud=%s\n' "$(cat /var/lib/cloud/.autodetect)"
nft list table inet fortis >/dev/null
printf 'image_%s\n' "$(grep '^commit=' /etc/fortis-image)"
sed -n '/^kernel_/p' /etc/fortis-image
printf 'health=\n'
env FORTIS_NATIVE_WAIT_LOCK=1 fortis status
GUEST
}

deadline=$(($(date +%s) + limit))
while [ "$(date +%s)" -lt "$deadline" ]; do
  if grep -qi 'kernel panic' "$report/serial.log" 2>/dev/null; then fail "kernel panic"; fi
  kill -0 "$pid" 2>/dev/null || fail "QEMU exited before the host was healthy"
  if guest_probe >"$report/health.txt" 2>"$report/ssh.log"; then
    grep -Fxq "kernel=$kernel" "$report/health.txt" || fail "unexpected guest kernel"
    grep -Fxq "firmware=$firmware" "$report/health.txt" || fail "unexpected firmware"
    grep -Eq "^root=$root_pattern$" "$report/health.txt" || fail "unexpected root device"
    tail_sectors=$(sed -n 's/^root_tail_sectors=//p' "$report/health.txt")
    case "$tail_sectors" in ''|*[!0-9]*) fail "invalid root partition geometry" ;; esac
    [ "$tail_sectors" -le 2048 ] || fail "first boot did not grow the root partition"
    grep -Fxq 'root_growth=complete' "$report/health.txt" || fail "ext4 root growth did not complete"
    partuuid=$(sed -n 's/^root_partuuid=//p' "$report/health.txt")
    printf '%s\n' "$partuuid" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' ||
      fail "mounted root has no GPT partition UUID"
    grep -Fxq "root_argument=PARTUUID=$partuuid" "$report/health.txt" || fail "kernel did not boot by root PARTUUID"
    grep -Fxq "fstab_root=PARTUUID=$partuuid" "$report/health.txt" || fail "fstab did not use root PARTUUID"
    grep -Fxq "kernel_root_partuuid=$partuuid" "$report/health.txt" || fail "root PARTUUID did not match image metadata"
    grep -Fxq '# CONFIG_MODULES is not set' "$report/health.txt" || fail "running kernel supports modules"
    grep -Fxq 'proc_modules=absent' "$report/health.txt" || fail "/proc/modules exists"
    grep -Fxq '# CONFIG_BLK_DEV_INITRD is not set' "$report/health.txt" || fail "running kernel supports an initramfs"
    grep -Fxq 'boot_initramfs=absent' "$report/health.txt" || fail "expected the installed boot files without an initramfs"
    grep -Fxq 'cloud=nocloud' "$report/health.txt" || fail "NoCloud bootstrap was not selected"
    if grep -Eq '"runsIn"[[:space:]]*:[[:space:]]*"machine"' "$report/health.txt" &&
       grep -Eq '"state"[[:space:]]*:[[:space:]]*"serving"' "$report/health.txt" &&
       grep -Eq '"status"[[:space:]]*:[[:space:]]*200' "$report/health.txt"; then
      if grep -qi 'kernel panic' "$report/serial.log" 2>/dev/null; then fail "kernel panic"; fi
      printf '%s/%s: healthy Node OS (%s)\n' "$firmware" "$bus" "$kernel"
      exit 0
    fi
  fi
  sleep 2
done
fail "timed out waiting for healthy Node OS"
