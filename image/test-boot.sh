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
check_reboot=${FORTIS_BOOT_REBOOT:-0}
check_acpi=${FORTIS_BOOT_ACPI_POWEROFF:-0}
check_dhcp_route=${FORTIS_BOOT_DHCP_ROUTE:-0}
restrict_network=on
case "$check_dhcp_route" in
  0) ;;
  1) restrict_network=off ;; # Use an isolated QEMU runner, such as Docker --network none.
  *) echo "FORTIS_BOOT_DHCP_ROUTE must be 0 or 1." >&2; exit 2 ;;
esac
state_disk=${FORTIS_BOOT_STATE_DISK:-}
state_proof=${FORTIS_BOOT_STATE_PROOF:-}
case "$port:$limit" in *[!0-9:]*) echo "Expected numeric port and timeout" >&2; exit 2 ;; esac
case "$check_reboot" in 0|1) ;; *) echo "FORTIS_BOOT_REBOOT must be 0 or 1." >&2; exit 2 ;; esac
case "$check_acpi" in 0|1) ;; *) echo "FORTIS_BOOT_ACPI_POWEROFF must be 0 or 1." >&2; exit 2 ;; esac
case "$state_proof" in
  '') ;;
  write|verify|replace|rollback) [ -n "$state_disk" ] || { echo "The proof needs a state disk." >&2; exit 2; } ;;
  write-root) [ -z "$state_disk" ] || { echo "The root proof needs a single-disk VM." >&2; exit 2; } ;;
  *) echo "FORTIS_BOOT_STATE_PROOF must be write, verify, replace, rollback or write-root." >&2; exit 2 ;;
esac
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
if [ "${FORTIS_BOOT_JSON_METADATA:-0}" -eq 1 ]; then
  # ssh-keygen is run without an operator-supplied comment.
  key=$(cut -d " " -f 1,2 "$tmp/client.pub")
  printf '{"instance-id":"fortis-qemu","local-hostname":"fortis-qemu","public-keys":["%s"]}\n' "$key" > "$tmp/meta-data"
else
  {
    printf 'instance-id: fortis-qemu\nlocal-hostname: fortis-qemu\n'
    printf 'public-keys:\n  0:\n    openssh-key: %s\n' "$(cat "$tmp/client.pub")"
  } > "$tmp/meta-data"
fi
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
  -smp "${FORTIS_QEMU_SMP:-2}" -m 2048 -display none \
  -serial "file:$report/serial.log" \
  -netdev "user,id=net,restrict=$restrict_network,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=net \
  -drive "if=none,id=root,format=qcow2,file=$tmp/boot.qcow2"
if [ "$check_acpi" -eq 1 ]; then
  mkfifo "$tmp/monitor.in" "$tmp/monitor.out"
  # Hold both ends open so neither QEMU nor the test blocks opening a FIFO.
  exec 3<>"$tmp/monitor.in" 4<>"$tmp/monitor.out"
  set -- "$@" -monitor "pipe:$tmp/monitor"
else
  set -- "$@" -monitor none
fi
if [ "$check_reboot" -eq 0 ]; then set -- "$@" -no-reboot; fi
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
if [ -n "$state_disk" ]; then
  [ -f "$state_disk" ] || { echo "Missing ext4 state disk: $state_disk" >&2; exit 2; }
  set -- "$@" -drive "if=none,id=state,file=$state_disk,format=raw" -device virtio-blk-pci,drive=state
fi
qemu-system-x86_64 "$@" >"$report/qemu.log" 2>&1 &
pid=$!

fail() {
  echo "$firmware/$bus: $1 (reports: $report)" >&2
  tail -n 25 "$report/serial.log" >&2 || true
  cat "$report/qemu.log" >&2
  exit 1
}
guest_ssh() {
  timeout 10 ssh -F /dev/null -i "$tmp/client" -p "$port" \
    -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=2 \
    -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$tmp/known_hosts" alpine@127.0.0.1 "$@"
}
guest_probe() {
  guest_ssh "doas sh -se -- $check_dhcp_route" <<'GUEST'
printf 'kernel=%s\n' "$(uname -r)"
printf 'boot_id=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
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
if grep -q ' /boot vfat ' /proc/mounts && [ -f /boot/efi/boot/bootx64.efi ]; then
  printf 'efi_case_insensitive=yes\n'
fi
gzip -dc /proc/config.gz | grep -Ex '# CONFIG_(MODULES|BLK_DEV_INITRD|WIREGUARD) is not set|CONFIG_(TUN|NET_UDP_TUNNEL)=y'
if [ -c /dev/net/tun ]; then printf 'tun_device=available\n'; fi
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
if grep -qx 'vm_init=fortis' /etc/fortis-image; then
  [ "$(readlink /proc/1/exe)" = /usr/libexec/fortis/fortis-init ]
  [ ! -e /sbin/openrc ]
  printf 'vm_init=fortis\n'
fi
if grep -qx 'vm_provision=fortis' /etc/fortis-image; then
  [ ! -e /usr/sbin/tiny-cloud ]
  [ "$(hostname)" = fortis-qemu ]
  if [ "$1" -eq 1 ]; then
    ip -4 route show default | grep -q '^default via '
    grep -Eq '^nameserver[[:space:]]+[0-9.]+' /etc/resolv.conf
    printf 'dhcp_route_dns=present\n'
  fi
  grep -qx 'ID=fortis-node-os' /etc/os-release
  [ "$(stat -c '%u:%g:%a' /etc/shadow)" = 0:42:640 ]
  [ "$(stat -c '%u:%g:%a' /tmp)" = 0:0:1777 ]
  printf 'vm_provision=fortis\n'
fi
if grep -qx 'vm_state_volume=fortis-state' /etc/fortis-image; then
  mountpoint -q /var/lib/fortis
  grep -qx fortis-state-v1 /var/lib/fortis/.fortis-state-layout
  printf 'state_volume=mounted\n'
fi
if grep -qx 'vm_os_updates=image-replacement' /etc/fortis-image; then
  ! command -v apk >/dev/null 2>&1
  [ ! -d /etc/apk/keys ]
  printf 'apk=absent\n'
fi
if grep -qx 'vm_busybox=reduced' /etc/fortis-image; then
  grep -qx 'profile=vm' /usr/share/fortis/busybox.provenance
  [ "$(busybox --list | wc -l)" -le 120 ]
  printf 'vm_busybox=reduced\n'
fi
if grep -q '^fortiswire_manifest_sha256=' /etc/fortis-image; then
  for program in fortiswired fortis-register fortis-receipt channel-guard gateway-guard certificate-guard; do [ -x "/usr/libexec/fortis/$program" ]; done
  if [ ! -e /etc/fortis/fortiswire.enabled ] && ! pidof fortiswired fortis-register >/dev/null &&
     ! ps -o args | grep -q "[a]ccess-lists" &&
     ! grep -qi ':A0F2 ' /proc/net/udp && [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]; then
    printf 'fortiswire_gateway=off\n'
  else
    printf 'fortiswire_gateway=on\n'
  fi
fi
printf 'image_%s\n' "$(grep '^commit=' /etc/fortis-image)"
sed -n '/^kernel_/p' /etc/fortis-image
printf 'health=\n'
env FORTIS_NATIVE_WAIT_LOCK=1 fortis status
GUEST
}

serving() {
  grep -Eq '"runsIn"[[:space:]]*:[[:space:]]*"machine"' "$1" &&
    grep -Eq '"state"[[:space:]]*:[[:space:]]*"serving"' "$1" &&
    grep -Eq '"status"[[:space:]]*:[[:space:]]*200' "$1"
}

identity() {
  sed -n 's/.*"identity":\({[^}]*}\).*/\1/p' "$1"
}

reboot_probe() {
  original_boot=$(sed -n 's/^boot_id=//p' "$report/health.txt")
  original_identity=$(identity "$report/health.txt")
  if [ -z "$original_boot" ] || [ -z "$original_identity" ]; then fail "missing pre-reboot state"; fi
  guest_ssh 'doas reboot' >>"$report/ssh.log" 2>&1 || true
  reboot_deadline=$(($(date +%s) + limit))
  while [ "$(date +%s)" -lt "$reboot_deadline" ]; do
    kill -0 "$pid" 2>/dev/null || fail "QEMU exited during reboot"
    if guest_probe >"$report/after-reboot.txt" 2>"$report/reboot-ssh.log"; then
      reboot_id=$(sed -n 's/^boot_id=//p' "$report/after-reboot.txt")
      if [ -n "$reboot_id" ] && [ "$reboot_id" != "$original_boot" ] && serving "$report/after-reboot.txt"; then
        [ "$(identity "$report/after-reboot.txt")" = "$original_identity" ] || fail "node identity changed"
        grep -Fxq 'root_growth=complete' "$report/after-reboot.txt" || fail "root-growth state was lost"
        printf '%s/%s: healthy Node OS after reboot with the same identity\n' "$firmware" "$bus"
        return
      fi
    fi
    sleep 2
  done
  fail "timed out waiting for a new healthy boot"
}

finish_state_check() {
  if [ "$state_proof" = write-root ]; then
    guest_ssh 'doas sh -ec "! mountpoint -q /var/lib/fortis"' || fail "state was on a separate volume"
  else
    grep -Fxq 'state_volume=mounted' "$report/health.txt" || fail "state volume is not mounted"
  fi
  case "$state_proof" in
    write|write-root)
      guest_ssh 'doas sh -ec "umask 077; printf %s fortis-replacement-test >/var/lib/fortis/.replacement-probe"' ||
        fail "could not write state-volume proof"
      ;;
    verify|replace|rollback)
      guest_ssh 'doas grep -xq fortis-replacement-test /var/lib/fortis/.replacement-probe' ||
        fail "replacement did not preserve the state-volume proof"
      ;;
  esac
  if [ "$state_proof" = replace ]; then
    guest_ssh 'doas sh -ec "umask 077; printf %s fortis-rollback-test >/var/lib/fortis/.rollback-probe; sync"' ||
      fail "could not write the rollback proof on the replacement"
  elif [ "$state_proof" = rollback ]; then
    guest_ssh 'doas grep -xq fortis-rollback-test /var/lib/fortis/.rollback-probe' ||
      fail "rollback did not preserve the write made by the replacement"
  fi
}

poweroff_guest() {
  if [ "$check_acpi" -eq 1 ]; then
    # Only the button is pressed here, so anything Fortis init reports from now
    # on is its answer to it.
    log_before=$(wc -c <"$report/serial.log")
    printf 'system_powerdown\n' >&3
  else
    guest_ssh 'doas poweroff' >>"$report/ssh.log" 2>&1 || true
  fi
  shutdown_deadline=$(($(date +%s) + limit))
  while kill -0 "$pid" 2>/dev/null && [ "$(date +%s)" -lt "$shutdown_deadline" ]; do sleep 1; done
  if kill -0 "$pid" 2>/dev/null; then fail "guest did not power off"; fi
  wait "$pid" || fail "guest failed during shutdown"
  pid=
  grep -q 'Power down' "$report/serial.log" || fail "guest did not power down cleanly"
  if [ "$check_acpi" -eq 1 ]; then
    # A login that ends can discard console output that is still waiting, so
    # the line about the button may be cut. Do not require all of it.
    tail -c "+$((log_before + 1))" "$report/serial.log" >"$report/shutdown.log"
    if ! grep -Fq 'fortis-init: ' "$report/shutdown.log" ||
      ! grep -Fq 'Power down' "$report/shutdown.log"; then
      fail "Fortis init did not observe the power button"
    fi
    if grep -Eq 'fortis-init: (unmount |remount root)' "$report/serial.log"; then
      fail "Fortis init could not finish filesystem shutdown"
    fi
    printf '%s/%s: powered off through the ACPI power button\n' "$firmware" "$bus"
  fi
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
    grep -Fxq '# CONFIG_WIREGUARD is not set' "$report/health.txt" || fail "unexpected VPN driver"
    grep -Fxq 'CONFIG_TUN=y' "$report/health.txt" || fail "missing TUN support"
    grep -Fxq 'CONFIG_NET_UDP_TUNNEL=y' "$report/health.txt" || fail "missing UDP tunnel support"
    grep -Fxq 'tun_device=available' "$report/health.txt" || fail "missing TUN device"
    grep -Fxq 'proc_modules=absent' "$report/health.txt" || fail "/proc/modules exists"
    grep -Fxq '# CONFIG_BLK_DEV_INITRD is not set' "$report/health.txt" || fail "running kernel supports an initramfs"
    grep -Fxq 'boot_initramfs=absent' "$report/health.txt" || fail "expected the installed boot files without an initramfs"
    if grep -Fxq 'fortiswire_gateway=on' "$report/health.txt"; then fail "the FortisWire gateway is on by default"; fi
    grep -Fxq 'cloud=nocloud' "$report/health.txt" || fail "NoCloud bootstrap was not selected"
    if serving "$report/health.txt"; then
      if grep -qi 'kernel panic' "$report/serial.log" 2>/dev/null; then fail "kernel panic"; fi
      printf '%s/%s: healthy Node OS (%s)\n' "$firmware" "$bus" "$kernel"
      if [ "$check_reboot" -eq 1 ]; then reboot_probe; fi
      if [ "${FORTIS_BOOT_CHECK_EFI:-0}" = 1 ]; then
        grep -Fxq 'efi_case_insensitive=yes' "$report/health.txt" || fail "EFI file lookup failed on first boot"
        if [ "$check_reboot" -eq 1 ]; then
          grep -Fxq 'efi_case_insensitive=yes' "$report/after-reboot.txt" || fail "EFI file lookup failed after reboot"
        fi
        if grep -qi 'not a recommended IO charset for FAT' "$report/serial.log"; then
          fail "unsupported EFI mount charset"
        fi
      fi
      if [ -n "$state_disk" ] || [ "$state_proof" = write-root ]; then finish_state_check; fi
      if [ -n "$state_disk" ] || [ "$state_proof" = write-root ] || [ "$check_acpi" -eq 1 ]; then poweroff_guest; fi
      if [ "$state_proof" = write-root ]; then
        qemu-img convert -O qcow2 -c "$tmp/boot.qcow2" "$report/booted-source.qcow2"
      fi
      exit 0
    fi
  fi
  sleep 2
done
fail "timed out waiting for healthy Node OS"
