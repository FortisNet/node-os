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

/* Optional batch interface, version 1. A worker probes it with GW_CAPS and
 * keeps read() and write() when the probe fails, so old and new workers and
 * drivers interoperate. The layout is fixed width with no pointers and no
 * padding. Records are processed one at a time through the same scratch as
 * the scalar calls: each gets its own sequence, its own tag, its own replay
 * decision and its own expiry check, and the scratch is cleared after each.
 * No plaintext leaves the kernel before its tag has verified. */
#define GW_BATCH_VERSION 1
#define GW_BATCH_MAX 8
#define GW_SLOT 1436
enum { GW_DELIVERED, GW_DROPPED, GW_REJECTED, GW_EMPTY, GW_FAILED };
struct gw_caps {
	__u32 version, max_records, max_plain, reserved;
};
struct gw_record {
	__u16 length, outcome;
	__u32 reserved;
};
struct gw_batch_head {
	__u32 version, count, done, reserved;
	struct gw_record record[GW_BATCH_MAX];
};
struct gw_batch {
	struct gw_batch_head head;
	__u8 data[GW_BATCH_MAX][GW_SLOT];
};
#define GW_CAPS _IOR('F', 0x73, struct gw_caps)
#define GW_SEND _IOWR('F', 0x74, struct gw_batch)
#define GW_RECV _IOWR('F', 0x75, struct gw_batch)

static long gw_caps(void __user *arg);
static long gw_send_batch(struct gw_session *g, void __user *arg);
static long gw_recv_batch(struct gw_session *g, void __user *arg);

static long gw_bind(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct gw_session *g = file->private_data;
	struct gw_install req = {};
	struct sockaddr_in peer;
	struct socket *udp;
	int ret = -EFAULT;

	if (cmd == GW_NEW)
		return gw_new(g);
	if (cmd == GW_CAPS)
		return gw_caps((void __user *)arg);
	if (cmd == GW_SEND)
		return gw_send_batch(g, (void __user *)arg);
	if (cmd == GW_RECV)
		return gw_recv_batch(g, (void __user *)arg);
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

static long gw_caps(void __user *arg)
{
	struct gw_caps caps = {
		.version = GW_BATCH_VERSION, .max_records = GW_BATCH_MAX, .max_plain = GW_MAX,
	};

	BUILD_BUG_ON(sizeof(struct gw_record) != 8 || sizeof(struct gw_batch_head) != 80 ||
		     sizeof(struct gw_batch) != 80 + GW_BATCH_MAX * GW_SLOT);
	return copy_to_user(arg, &caps, sizeof(caps)) ? -EFAULT : 0;
}

/* Validate the whole request before any record is touched. */
static int gw_batch_begin(struct gw_batch_head *h, void __user *arg, bool sending)
{
	u32 i;

	if (copy_from_user(h, arg, sizeof(*h)))
		return -EFAULT;
	if (h->version != GW_BATCH_VERSION || !h->count || h->count > GW_BATCH_MAX || h->reserved)
		return -EINVAL;
	for (i = 0; i < GW_BATCH_MAX; i++) {
		if (h->record[i].reserved || h->record[i].outcome)
			return -EINVAL;
		if (sending && i < h->count &&
		    (!h->record[i].length || h->record[i].length > GW_MAX))
			return -EINVAL;
	}
	h->done = 0;
	return 0;
}

/* Slots below done have each consumed exactly one sequence, whatever their
 * outcome. Slots from done on have consumed none. A consumed sequence is
 * never restored. GW_DROPPED means the socket refused the datagram.
 * GW_FAILED means a hard error after the sequence was spent: the caller must
 * end the session. A hard error before any slot is processed is returned. */
static long gw_send_batch(struct gw_session *g, void __user *arg)
{
	struct gw_batch __user *user = arg;
	struct gw_batch_head h;
	int err, ret = 0;
	u32 i;

	err = gw_batch_begin(&h, arg, true);
	if (err)
		return err;
	mutex_lock(&g->lock);
	for (i = 0; i < h.count; i++) {
		struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
		u32 n = h.record[i].length;
		struct kvec v = { g->wire, PREFIX + n + TAG };

		if (!g->udp || g->next >= LIMIT || ktime_get_ns() >= g->expires) {
			ret = -EKEYEXPIRED;
			break;
		}
		if (copy_from_user(g->plain, user->data[i], n)) {
			memzero_explicit(g->plain, n);
			ret = -EFAULT;
			break;
		}
		g->wire[0] = 0xe1;
		put_unaligned_be32(g->next++, g->wire + 1);
		memcpy(g->tx.nonce + 12, g->wire + 1, 4);
		kernel_fpu_begin();
		err = fw_seal(g->wire + PREFIX, g->plain, n, g->wire, PREFIX,
			      g->tx.nonce, g->tx.key);
		kernel_fpu_end();
		memzero_explicit(g->plain, n);
		h.done = i + 1;
		if (err || ktime_get_ns() >= g->expires) {
			h.record[i].outcome = GW_FAILED;
			break;
		}
		err = kernel_sendmsg(g->udp, &msg, &v, 1, v.iov_len);
		if (err == v.iov_len) {
			h.record[i].outcome = GW_DELIVERED;
		} else if (err == -EAGAIN || err == -ENOBUFS || err == -EMSGSIZE) {
			h.record[i].outcome = GW_DROPPED;
		} else {
			h.record[i].outcome = GW_FAILED;
			break;
		}
	}
	mutex_unlock(&g->lock);
	if (copy_to_user(arg, &h, sizeof(h)))
		return -EFAULT;
	return h.done ? 0 : ret;
}

/* Each datagram is checked on its own against the same window. Only an
 * authenticated record advances it. A rejected datagram is consumed and its
 * slot is left untouched. GW_EMPTY is always the last processed slot. */
static long gw_recv_batch(struct gw_session *g, void __user *arg)
{
	struct gw_batch __user *user = arg;
	struct gw_batch_head h;
	int err, ret = 0;
	u32 i;

	err = gw_batch_begin(&h, arg, false);
	if (err)
		return err;
	mutex_lock(&g->lock);
	for (i = 0; i < h.count; i++) {
		struct msghdr msg = {};
		struct kvec v = { g->wire, sizeof(g->wire) };
		u32 seq, gap, len;
		int bytes;

		h.record[i].length = 0;
		if (!g->udp || ktime_get_ns() >= g->expires) {
			ret = -EKEYEXPIRED;
			break;
		}
		bytes = kernel_recvmsg(g->udp, &msg, &v, 1, v.iov_len, MSG_DONTWAIT);
		if (bytes == -EAGAIN) {
			h.record[i].outcome = GW_EMPTY;
			h.done = i + 1;
			break;
		}
		if (bytes < 0) {
			ret = bytes;
			break;
		}
		h.done = i + 1;
		h.record[i].outcome = GW_REJECTED;
		if (bytes <= PREFIX + TAG || bytes >= sizeof(g->wire) ||
		    (msg.msg_flags & MSG_TRUNC) || g->wire[0] != 0xe1)
			continue;
		seq = get_unaligned_be32(g->wire + 1);
		if (seq >= LIMIT)
			continue;
		if (seq <= g->highest) {
			gap = g->highest - seq;
			if (gap >= 64 || (g->seen & BIT_ULL(gap)))
				continue;
		}
		len = bytes - PREFIX - TAG;
		memcpy(g->rx.nonce + 12, g->wire + 1, 4);
		kernel_fpu_begin();
		err = fw_open(g->plain, g->wire + PREFIX, len, g->wire, PREFIX,
			      g->rx.nonce, g->rx.key);
		kernel_fpu_end();
		if (err || ktime_get_ns() >= g->expires) {
			memzero_explicit(g->plain, len);
			continue;
		}
		if (seq > g->highest) {
			gap = seq - g->highest;
			g->seen = gap >= 64 ? 0 : g->seen << gap;
			g->highest = seq;
		}
		g->seen |= BIT_ULL(g->highest - seq);
		err = copy_to_user(user->data[i], g->plain, len);
		memzero_explicit(g->plain, len);
		if (err) {
			h.done = i;
			ret = -EFAULT;
			break;
		}
		h.record[i].length = len;
		h.record[i].outcome = GW_DELIVERED;
	}
	mutex_unlock(&g->lock);
	if (ret == -EFAULT || copy_to_user(arg, &h, sizeof(h)))
		return -EFAULT;
	return h.done ? 0 : ret;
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
