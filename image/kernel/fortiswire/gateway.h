// SPDX-License-Identifier: GPL-2.0-only
/* One descriptor per authenticated UDP epoch. Only the gateway opens this
 * device, before dropping capabilities. The worker binds a connected socket
 * once, after checking the DTLS peer pin. Policy and TUN stay in userspace. */
#include <linux/anon_inodes.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#define GW_MAX 1435
struct gw_install {
	struct direction tx, rx;
	__s32 fd;
	__u32 lifetime_ms;
};
#define GW_BIND _IOW('F', 0x71, struct gw_install)
struct gw_session {
	struct mutex lock;
	struct socket *udp;
	struct direction tx, rx;
	u64 expires, seen;
	u32 next, highest;
	u8 plain[GW_MAX], wire[PREFIX + GW_MAX + TAG + 1];
};

static int gw_open(struct inode *inode, struct file *file)
{
	struct gw_session *g;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	g = kzalloc(sizeof(*g), GFP_KERNEL_ACCOUNT);
	if (!g)
		return -ENOMEM;
	mutex_init(&g->lock);
	file->private_data = g;
	return nonseekable_open(inode, file);
}

/* The managed daemon opens a single device before dropping privileges.
 * Each renewal obtains a new descriptor. A live epoch cannot be reset. */
#define GW_NEW _IO('F', 0x72)
static const struct file_operations gw_ops;
static long gw_new(struct gw_session *factory)
{
	struct gw_session *g;
	int fd;

	mutex_lock(&factory->lock);
	if (factory->udp) {
		mutex_unlock(&factory->lock);
		return -EBUSY;
	}
	mutex_unlock(&factory->lock);
	g = kzalloc(sizeof(*g), GFP_KERNEL_ACCOUNT);
	if (!g)
		return -ENOMEM;
	mutex_init(&g->lock);
	fd = anon_inode_getfd("fortiswire-session", &gw_ops, g, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		kfree_sensitive(g);
	return fd;
}

static long gw_bind(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct gw_session *g = file->private_data;
	struct gw_install req = {};
	struct sockaddr_in peer;
	struct socket *udp;
	int ret = -EFAULT;

	if (cmd == GW_NEW)
		return gw_new(g);
	if (cmd != GW_BIND)
		return -ENOTTY;
	if (copy_from_user(&req, (const void __user *)arg, sizeof(req)))
		goto out;
	ret = -EINVAL;
	if (!req.lifetime_ms || (req.lifetime_ms > 300000 && req.lifetime_ms != 1200000) ||
	    !memcmp(req.tx.key, req.rx.key, 16))
		goto out;
	udp = sockfd_lookup(req.fd, &ret);
	if (!udp)
		goto out;
	ret = -EINVAL;
	if (!udp->sk || udp->type != SOCK_DGRAM || udp->sk->sk_family != AF_INET ||
	    udp->sk->sk_protocol != IPPROTO_UDP ||
	    kernel_getpeername(udp, (struct sockaddr *)&peer) != sizeof(peer) ||
	    !peer.sin_port)
		goto put;
	mutex_lock(&g->lock);
	ret = -EBUSY;
	if (!g->udp) {
		g->tx = req.tx;
		g->rx = req.rx;
		g->expires = ktime_get_ns() + (u64)req.lifetime_ms * NSEC_PER_MSEC;
		g->udp = udp;
		ret = 0;
	}
	mutex_unlock(&g->lock);
put:
	if (ret)
		sockfd_put(udp);
out:
	memzero_explicit(&req, sizeof(req));
	return ret;
}

static ssize_t gw_write(struct file *file, const char __user *buf, size_t n, loff_t *off)
{
	struct gw_session *g = file->private_data;
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
	struct kvec v = { g->wire, PREFIX + n + TAG };
	int ret = -EKEYEXPIRED;

	if (!n || n > GW_MAX)
		return -EMSGSIZE;
	mutex_lock(&g->lock);
	if (!g->udp || g->next >= LIMIT || ktime_get_ns() >= g->expires)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(g->plain, buf, n))
		goto out;
	g->wire[0] = 0xe1;
	put_unaligned_be32(g->next++, g->wire + 1);
	memcpy(g->tx.nonce + 12, g->wire + 1, 4);
	kernel_fpu_begin();
	ret = fw_seal(g->wire + PREFIX, g->plain, n, g->wire, PREFIX,
		      g->tx.nonce, g->tx.key);
	kernel_fpu_end();
	if (ret || ktime_get_ns() >= g->expires) {
		ret = -EKEYREJECTED;
		goto out;
	}
	ret = kernel_sendmsg(g->udp, &msg, &v, 1, v.iov_len);
	if (ret >= 0)
		ret = ret == v.iov_len ? (int)n : -EIO;
out:
	memzero_explicit(g->plain, n);
	mutex_unlock(&g->lock);
	return ret;
}

static ssize_t gw_read(struct file *file, char __user *buf, size_t n, loff_t *off)
{
	struct gw_session *g = file->private_data;
	struct msghdr msg = {};
	struct kvec v = { g->wire, sizeof(g->wire) };
	u32 seq, gap, len;
	int bytes, err, ret = -EKEYEXPIRED;

	if (n < GW_MAX)
		return -EMSGSIZE;
	mutex_lock(&g->lock);
	if (!g->udp || ktime_get_ns() >= g->expires)
		goto out;
	bytes = kernel_recvmsg(g->udp, &msg, &v, 1, v.iov_len, MSG_DONTWAIT);
	if (bytes < 0) {
		ret = bytes;
		goto out;
	}
	ret = -EBADMSG;
	if (bytes <= PREFIX + TAG || bytes >= sizeof(g->wire) ||
	    (msg.msg_flags & MSG_TRUNC) || g->wire[0] != 0xe1)
		goto out;
	seq = get_unaligned_be32(g->wire + 1);
	if (seq >= LIMIT)
		goto out;
	if (seq <= g->highest) {
		gap = g->highest - seq;
		if (gap >= 64 || (g->seen & BIT_ULL(gap)))
			goto out;
	}
	len = bytes - PREFIX - TAG;
	memcpy(g->rx.nonce + 12, g->wire + 1, 4);
	kernel_fpu_begin();
	err = fw_open(g->plain, g->wire + PREFIX, len, g->wire, PREFIX,
		      g->rx.nonce, g->rx.key);
	kernel_fpu_end();
	if (err || ktime_get_ns() >= g->expires)
		goto wipe;
	if (seq > g->highest) {
		gap = seq - g->highest;
		g->seen = gap >= 64 ? 0 : g->seen << gap;
		g->highest = seq;
	}
	g->seen |= BIT_ULL(g->highest - seq);
	ret = copy_to_user(buf, g->plain, len) ? -EFAULT : (int)len;
wipe:
	memzero_explicit(g->plain, len);
out:
	mutex_unlock(&g->lock);
	return ret;
}

static int gw_release(struct inode *inode, struct file *file)
{
	struct gw_session *g = file->private_data;

	if (g->udp)
		sockfd_put(g->udp);
	kfree_sensitive(g);
	return 0;
}

static const struct file_operations gw_ops = {
	.open = gw_open, .unlocked_ioctl = gw_bind, .read = gw_read,
	.write = gw_write, .release = gw_release,
};
static struct miscdevice gateway = {
	.minor = MISC_DYNAMIC_MINOR, .name = "fortiswire-gateway", .fops = &gw_ops, .mode = 0600,
};
