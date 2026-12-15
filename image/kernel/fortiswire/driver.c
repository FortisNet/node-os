// SPDX-License-Identifier: GPL-2.0-only
/* Two independent interfaces. The PID 1 lab adapter is loopback-only.
 * gateway.h provides per-session UDP record processing to fortiswired. */
#include <linux/etherdevice.h>
#include <linux/file.h>
#include <linux/if_arp.h>
#include <linux/kthread.h>
#include <linux/miscdevice.h>
#include <linux/netdevice.h>
#include <linux/unaligned.h>
#include <linux/uaccess.h>
#include <net/ip.h>
#include <net/sock.h>
#ifdef CONFIG_ARM64
#include <asm/fpu.h>
#include <asm/cpufeature.h>
#define has_aes() cpu_have_named_feature(AES)
#else
#include <asm/fpu/api.h>
#define has_aes() boot_cpu_has(X86_FEATURE_AES)
#endif
#include "crypto.h"

#define PREFIX 5
#define TAG 16
#define LIMIT (1U << 20)
#define MTU 1420
#define WIRE (PREFIX + 6 + MTU + TAG)
struct direction {
	u8 key[16], nonce[16];
};
struct fw_state {
	struct direction tx, rx;
	struct socket *udp;
	struct task_struct *reader;
	struct work_struct sender;
	struct sk_buff_head pending;
	u64 expires;
	u32 next, highest;
	u64 seen;
	bool spent, server;
	u32 first_ip;
	u8 plain[MTU + 6], out[WIRE], in[WIRE + 1], decoded[MTU + 6];
};

/* The fixture deliberately accepts only unfragmented UDP between two
 * documentation addresses. Check lengths before reading either header. */
static bool permitted(const struct fw_state *s, const u8 *p, unsigned int n, bool from_peer)
{
	return n >= 28 && n <= MTU && p[0] == 0x45 && p[8] && p[9] == IPPROTO_UDP &&
		get_unaligned_be16(p+2) == n && !(get_unaligned_be16(p+6) & 0xbfff) &&
		get_unaligned_be16(p+24) == n-20 &&
		get_unaligned_be32(p+12) == s->first_ip + from_peer &&
		get_unaligned_be32(p+16) == s->first_ip + !from_peer &&
		!ip_compute_csum(p, 20);
}

static bool active(struct fw_state *s)
{
	return ktime_get_ns() < s->expires;
}

/* Only this work item reserves transmit sequence numbers. Failed sends
 * consume the reservation. Never perform SIMD in ndo_start_xmit. */
static void transmit(struct work_struct *work)
{
	struct fw_state *s = container_of(work, struct fw_state, sender);
	struct sk_buff *skb;

	while ((skb = skb_dequeue(&s->pending))) {
		struct msghdr msg = { .msg_flags = MSG_DONTWAIT };
		unsigned int n = skb->len;
		struct kvec vec = { s->out, PREFIX + 6 + n + TAG };
		int err;

		if (!active(s) || s->next >= LIMIT || n > MTU ||
		    skb_copy_bits(skb, 0, s->plain+6, n) ||
		    !permitted(s, s->plain+6, n, s->server))
			goto done;
		put_unaligned_be32(0x01010000, s->plain);
		put_unaligned_be16(n, s->plain+4);
		s->out[0] = 0xe1;
		put_unaligned_be32(s->next++, s->out+1);
		memcpy(s->tx.nonce+12, s->out+1, 4);
		kernel_fpu_begin();
		err = fw_seal(s->out+PREFIX, s->plain, n+6, s->out, PREFIX,
			      s->tx.nonce, s->tx.key);
		kernel_fpu_end();
		if (!err && active(s))
			kernel_sendmsg(s->udp, &msg, &vec, 1, vec.iov_len);
done:
		consume_skb(skb);
		cond_resched();
	}
}

static netdev_tx_t enqueue(struct sk_buff *skb, struct net_device *dev)
{
	struct fw_state *s = netdev_priv(dev);

	/* Single locked netdev TX queue, one consumer. */
	if (skb_queue_len(&s->pending) >= 64 || skb->len > MTU ||
	    skb_is_gso(skb) || skb->ip_summed == CHECKSUM_PARTIAL || !active(s)) {
		kfree_skb(skb);
	} else {
		skb_queue_tail(&s->pending, skb);
		schedule_work(&s->sender);
	}
	return NETDEV_TX_OK;
}

/* One receive thread owns the entire replay window. */
static void receive_one(struct net_device *dev, int bytes)
{
	struct fw_state *s = netdev_priv(dev);
	unsigned int len, seq, gap;
	struct sk_buff *skb;
	int err;

	if (bytes < PREFIX+TAG+6+28 || bytes > WIRE || !active(s) || s->in[0] != 0xe1)
		return;
	seq = get_unaligned_be32(s->in+1);
	if (seq >= LIMIT)
		return;
	if (seq <= s->highest) {
		gap = s->highest - seq;
		if (gap >= 64 || (s->seen & BIT_ULL(gap)))
			return;
	}
	len = bytes - PREFIX - TAG;
	memcpy(s->rx.nonce+12, s->in+1, 4);
	kernel_fpu_begin();
	err = fw_open(s->decoded, s->in+PREFIX, len, s->in, PREFIX,
		      s->rx.nonce, s->rx.key);
	kernel_fpu_end();
	if (err)
		return;
	if (seq > s->highest) {
		gap = seq - s->highest;
		s->seen = gap >= 64 ? 0 : s->seen << gap;
		s->highest = seq;
	}
	s->seen |= BIT_ULL(s->highest - seq);
	len -= 6;
	if (get_unaligned_be32(s->decoded) != 0x01010000 ||
	    get_unaligned_be16(s->decoded+4) != len ||
	    !permitted(s, s->decoded+6, len, !s->server) || !active(s))
		return;
	skb = netdev_alloc_skb_ip_align(dev, len);
	if (!skb)
		return;
	skb_put_data(skb, s->decoded+6, len);
	skb->protocol = htons(ETH_P_IP);
	skb_reset_network_header(skb);
	netif_rx(skb);
}

static int receiver(void *arg)
{
	struct net_device *dev = arg;
	struct fw_state *s = netdev_priv(dev);

	while (!kthread_should_stop() && active(s)) {
		struct kvec vec = { s->in, sizeof(s->in) };
		struct msghdr msg = {};
		int n = kernel_recvmsg(s->udp, &msg, &vec, 1, vec.iov_len, 0);

		if (n < 0 && n != -EAGAIN && n != -ECONNREFUSED)
			break;
		if (n > 0 && !(msg.msg_flags & MSG_TRUNC))
			receive_one(dev, n);
		cond_resched();
	}
	/* Keep the task alive until ndo_stop owns its teardown. */
	while (!kthread_should_stop())
		schedule_timeout_interruptible(HZ / 10);
	return 0;
}

static int start_lab(struct net_device *dev)
{
	struct fw_state *s = netdev_priv(dev);
	if (s->spent)
		return -EKEYREVOKED;
	s->udp->sk->sk_rcvtimeo = HZ / 10;
	if (!active(s))
		return -EKEYEXPIRED;
	s->reader = kthread_run(receiver, dev, "fortiswire-rx");
	if (IS_ERR(s->reader))
		return PTR_ERR(s->reader);
	s->spent = true;
	netif_start_queue(dev);
	return 0;
}

static int stop_lab(struct net_device *dev)
{
	struct fw_state *s = netdev_priv(dev);

	netif_tx_disable(dev);
	kthread_stop(s->reader);
	cancel_work_sync(&s->sender);
	skb_queue_purge(&s->pending);
	sockfd_put(s->udp);
	memzero_explicit(&s->tx, sizeof(s->tx));
	memzero_explicit(&s->rx, sizeof(s->rx));
	memzero_explicit(s->plain, sizeof(s->plain));
	memzero_explicit(s->decoded, sizeof(s->decoded));
	return 0;
}

static const struct net_device_ops ops = {
	.ndo_open = start_lab, .ndo_stop = stop_lab, .ndo_start_xmit = enqueue,
};
static void setup(struct net_device *dev)
{
	dev->netdev_ops = &ops;
	dev->type = ARPHRD_NONE;
	dev->flags = IFF_POINTOPOINT | IFF_NOARP;
	dev->mtu = dev->max_mtu = MTU;
	dev->min_mtu = 68;
	dev->priv_flags |= IFF_NO_QUEUE;
}

/* No permanent control surface: only the single-threaded guest init may
 * install a fresh connected socket. All other calls fail closed. */
static unsigned int installed; /* Only the guest init thread can write. */
static ssize_t install(struct file *file, const char __user *buf, size_t n, loff_t *pos)
{
	struct net_device *dev;
	struct fw_state *s;
	struct sockaddr_in addr;
	struct {
		u64 deadline;
		int fd;
		u32 role;
	} metadata;
	u64 now;
	int err;

	if (task_pid_nr(current) != 1 || !capable(CAP_NET_ADMIN) ||
	    n != 2*sizeof(struct direction) + sizeof(metadata))
		return -EPERM;
	if (copy_from_user(&metadata, buf + 2*sizeof(struct direction), sizeof(metadata)))
		return -EFAULT;
	now = ktime_get_ns();
	if (metadata.deadline <= now || metadata.deadline - now > 300ULL * NSEC_PER_SEC)
		return -EKEYEXPIRED;
	if (metadata.role != (installed & 1))
		return -EINVAL;
#ifdef CONFIG_ARM64
	/* The matched ARM comparison uses both ends of one session. */
	if (installed >= 4)
		return -EBUSY;
	dev = alloc_netdev(sizeof(*s), "lab%d", NET_NAME_ENUM, setup);
	if (dev)
		snprintf(dev->name, IFNAMSIZ, "lab%u", installed + 1);
#else
	if (installed)
		return -EBUSY;
	dev = alloc_netdev(sizeof(*s), "fortiswire0", NET_NAME_UNKNOWN, setup);
#endif
	if (!dev)
		return -ENOMEM;
	s = netdev_priv(dev);
	s->server = metadata.role;
	s->first_ip = 0xc0000201 + (installed & 2);
	s->expires = metadata.deadline;
	INIT_WORK(&s->sender, transmit);
	skb_queue_head_init(&s->pending);
	err = -EFAULT;
	if (copy_from_user(&s->tx, buf, sizeof(s->tx)) ||
	    copy_from_user(&s->rx, buf+sizeof(s->tx), sizeof(s->rx)))
		goto fail;
	err = -EINVAL;
	if (!memcmp(s->tx.key, s->rx.key, 16))
		goto fail;
	s->udp = sockfd_lookup(metadata.fd, &err);
	if (!s->udp)
		goto fail;
	err = -EINVAL;
	if (s->udp->type != SOCK_DGRAM || s->udp->sk->sk_family != AF_INET ||
	    s->udp->sk->sk_protocol != IPPROTO_UDP ||
	    kernel_getsockname(s->udp, (struct sockaddr *)&addr) != sizeof(addr) ||
	    addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
	    kernel_getpeername(s->udp, (struct sockaddr *)&addr) != sizeof(addr) ||
	    addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
		goto put;
	err = register_netdev(dev);
	if (!err) {
		installed++;
		return n;
	}
put:
	sockfd_put(s->udp);
fail:
	memzero_explicit(&s->tx, sizeof(s->tx));
	memzero_explicit(&s->rx, sizeof(s->rx));
	free_netdev(dev);
	return err;
}
static const struct file_operations control_ops = { .write = install };
static struct miscdevice control = {
	.minor = MISC_DYNAMIC_MINOR, .name = "fortiswire", .fops = &control_ops, .mode = 0600,
};
#include "gateway.h"
static bool enabled = true;
static int __init disable_fortiswire(char *unused)
{
	if (!*unused)
		enabled = false;
	return 1;
}
__setup("fortiswire=off", disable_fortiswire);
static int __init fortiswire_init(void)
{
	/* Same draft 15 A.2.2 test vector as the userspace library. */
	static const u8 key[16] = {0x10, 1}, nonce[16] = {0x10, 0, 2};
	static const u8 expected[32] = {
		0xc1,0xc0,0xe5,0x8b,0xd9,0x13,0x00,0x6f,0xeb,0xa0,0x0f,0x4b,0x3c,0xc3,0x59,0x4e,
		0xab,0xe0,0xec,0xe8,0x0c,0x24,0x86,0x8a,0x22,0x6a,0x35,0xd1,0x6b,0xda,0xe3,0x7a};
	u8 out[32], recovered[16], plain[16] = {};
	int err;

	if (!enabled || !has_aes())
		return 0;
	kernel_fpu_begin();
	err = fw_seal(out, plain, 16, NULL, 0, nonce, key);
	err |= fw_open(recovered, expected, 16, NULL, 0, nonce, key);
	kernel_fpu_end();
	if (err || memcmp(expected, out, 32) || memcmp(plain, recovered, 16))
		return -EKEYREJECTED;
	pr_info("fortiswire: AEGIS-128L KAT passed\n");
	err = misc_register(&control);
	if (err)
		return err;
	err = misc_register(&gateway);
	if (err)
		misc_deregister(&control);
	return err;
}
late_initcall(fortiswire_init);
