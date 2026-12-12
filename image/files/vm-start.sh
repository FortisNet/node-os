#!/bin/sh
# One-shot host setup before SSH and the Node service start.
set -eu

ensure_mount() {
  mountpoint -q "$2" || mount "$@"
}
ensure_mount proc /proc -t proc -o nosuid,nodev,noexec
ensure_mount sysfs /sys -t sysfs -o nosuid,nodev,noexec
mount -o remount,rw /
ensure_mount tmpfs /run -t tmpfs -o nosuid,nodev,mode=0755
mkdir -p /dev/pts /dev/shm /sys/fs/cgroup /run/lock /var/lib/cloud
ensure_mount devpts /dev/pts -t devpts -o nosuid,noexec,gid=5,mode=0620
ensure_mount tmpfs /dev/shm -t tmpfs -o nosuid,nodev,mode=1777
ensure_mount cgroup2 /sys/fs/cgroup -t cgroup2 -o nosuid,nodev,noexec
mdev -s
if [ -w /proc/sys/kernel/hotplug ]; then
  printf '%s\n' /sbin/mdev > /proc/sys/kernel/hotplug
fi
hostname "$(cat /etc/hostname)"
touch /run/fortis-mounted
attempts=5
while [ ! -S /dev/log ] && [ "$attempts" -gt 0 ]; do
  sleep 1
  attempts=$((attempts - 1))
done
ip link set dev lo up
nft -f /etc/nftables.nft
/usr/libexec/fortis/grow-root.sh
mountpoint -q /boot || mount /boot
if [ -x /usr/libexec/fortis/mount-state-volume.sh ]; then
  /usr/libexec/fortis/mount-state-volume.sh
fi
if [ -f /etc/fortis/sandbox.enabled ] && ! /usr/libexec/fortis/vm-sandbox.sh prepare; then
  echo 'Fortis sandbox could not prepare its socket and spool directories.' >&2
fi

config=/etc/fortis/orchestrator.conf
if [ -x /usr/libexec/fortis/vm-provision.sh ]; then
  if /usr/libexec/fortis/vm-provision.sh > /var/log/fortis-provision.log 2>&1; then
    :
  else
    result=$?
    # Kernel logging reaches the provider VGA console as well as serial.
    if [ -w /dev/kmsg ]; then
      printf '<3>Fortis first boot failed (exit %s):\n' "$result" > /dev/kmsg
      while IFS= read -r line; do
        printf '<3>fortis-provision: %s\n' "$line" > /dev/kmsg
      done < /var/log/fortis-provision.log
    fi
    exit "$result"
  fi
else
  tiny-cloud boot
  ifup -a
  tiny-cloud early
  tiny-cloud main
  tiny-cloud final
  if [ ! -e "$config" ] && [ ! -e /etc/fortis/first-boot.conf ] &&
    [ "$(head -n 1 /var/lib/cloud/user-data 2>/dev/null)" = '#fortis-settings' ]; then
    (umask 077 && tail -n +2 /var/lib/cloud/user-data >/etc/fortis/first-boot.conf)
  fi
fi
ssh-keygen -A
if [ -r /etc/ssh/ssh_host_ed25519_key.pub ] && [ -w /dev/kmsg ]; then
  if fingerprint=$(ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub); then
    printf '<5>Fortis SSH host key: %s\n' "$fingerprint" > /dev/kmsg
  fi
fi
/usr/libexec/fortis/native-controller "$config" first-boot >>/var/log/fortis-orchestrator.log 2>&1
