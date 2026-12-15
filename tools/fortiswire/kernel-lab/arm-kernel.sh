#!/bin/sh
# Run inside an isolated native ARM64 builder with the pinned Linux archive.
set -eu
mkdir /linux
cd /linux
tar xf /src.tar.xz --strip-components=1
make -s allnoconfig
for option in 64BIT MMU PRINTK BUG MULTIUSER POSIX_TIMERS \
    HIGH_RES_TIMERS FUTEX SYSVIPC SHMEM EPOLL EVENTFD \
    TIMERFD SIGNALFD FILE_LOCKING KALLSYMS PROC_FS SYSFS \
    SYSCTL PROC_SYSCTL TMPFS DEVTMPFS BLK_DEV_INITRD RD_GZIP \
    BINFMT_ELF BINFMT_SCRIPT TTY UNIX98_PTYS SERIAL_AMBA_PL011 SERIAL_AMBA_PL011_CONSOLE \
    ARM_AMBA OF ARM_GIC ARM_GIC_V3 ARM_ARCH_TIMER ARM_PSCI_FW \
    SMP PCI PCI_HOST_GENERIC VIRTIO_MENU VIRTIO_PCI VIRTIO_MMIO \
    VIRTIO_CONSOLE NET UNIX INET NETDEVICES NET_CORE \
    TUN WIREGUARD CRYPTO CRYPTO_MANAGER CRYPTO_AES CRYPTO_SIMD \
    KERNEL_MODE_NEON NET_NS NAMESPACES NET_SCHED PACKET NET_IPIP \
    IP_ADVANCED_ROUTER IP_MULTIPLE_TABLES IP_MROUTE ARM64_4K_PAGES ARCH_VIRT COMPAT_32BIT_TIME \
    ARM64_HW_AFDBM RANDOMIZE_BASE STACKPROTECTOR STACKPROTECTOR_STRONG CC_OPTIMIZE_FOR_PERFORMANCE HW_RANDOM \
    HW_RANDOM_VIRTIO PROC_PAGE_MONITOR INET_DIAG; do
  scripts/config -e "$option"
done
scripts/config --set-val NR_CPUS 4
cmp /out/gen/upstream.h /driver/gateway.h /driver/upstream.h
mkdir drivers/net/fortiswire
cp /driver/Makefile /driver/driver.c /driver/crypto.[ch] /driver/gateway.h /driver/upstream.h drivers/net/fortiswire/
echo "obj-y += fortiswire/" >> drivers/net/Makefile
if test "${SANITIZE:-0}" = 1; then
  scripts/config -e DEBUG_KERNEL -e KASAN -e KASAN_GENERIC -e KASAN_OUTLINE -e UBSAN -e UBSAN_BOUNDS
fi
make -s olddefconfig
for opt in WIREGUARD TUN CRYPTO_LIB_CHACHA_ARCH CRYPTO_LIB_POLY1305_ARCH VIRTIO_CONSOLE HW_RANDOM_VIRTIO; do
  grep -qx "CONFIG_$opt=y" .config
done
if test "${SANITIZE:-0}" = 1; then
  grep -qx CONFIG_KASAN=y .config
  grep -qx CONFIG_UBSAN=y .config
fi
make -sj7 Image
cp arch/arm64/boot/Image /out/
cp .config /out/arm.config
