/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_SOCKET_H
#define UKN_GUEST_SOCKET_H

#include <linux/ethtool.h>
#include <linux/filter.h>
#include <uapi/linux/if_xdp.h>
#include <uapi/linux/netfilter_ipv4/ip_tables.h>

/* Only GSTATS has a nested buffer. Marshal it separately and never
 * issue an ioctl against a host interface.
 */
static bool ifreq_command(u32 cmd)
{
	switch (cmd) {
	case TUNSETIFF:
	case SIOCGIFINDEX:
	case SIOCETHTOOL:
	case SIOCGIFNAME:
	case SIOCGIFFLAGS:
	case SIOCSIFFLAGS:
	case SIOCGIFADDR:
	case SIOCSIFADDR:
	case SIOCGIFNETMASK:
	case SIOCSIFNETMASK:
		return true;
	default:
		return false;
	}
}

static bool rtentry_command(u32 cmd)
{
	return cmd == SIOCADDRT || cmd == SIOCDELRT;
}

/* Caller already pinned io->placeholder via published_file(). */
static long guest_ifreq(struct binding *b, struct ukn_slot *slot,
			const unsigned long *args)
{
	void __user *arg = (void __user *)args[2];
	u32 cmd = (u32)args[1];
	u32 input = sizeof(struct ifreq), capacity = input;
	struct ukn_response resp;
	int err;

	BUILD_BUG_ON(sizeof(struct ifreq) != 40);
	if (copy_from_user(slot->data, arg, sizeof(struct ifreq)))
		return -EFAULT;
	if (cmd == SIOCETHTOOL) {
		struct ifreq *ifr = (void *)slot->data;
		struct ethtool_stats *stats = (void *)(ifr + 1);

		arg = ifr->ifr_data;
		ifr->ifr_data = NULL;
		if (copy_from_user(stats, arg, sizeof(*stats)))
			return -EFAULT;
		if (stats->cmd != ETHTOOL_GSTATS || !stats->n_stats ||
		    stats->n_stats > (UKN_DATA_SIZE - sizeof(*stats)) / sizeof(u64))
			return -EOPNOTSUPP;
		input += sizeof(*stats);
		capacity = sizeof(*stats) + stats->n_stats * sizeof(u64);
	}
	err = exchange_pull(b, UKN_SYSCALL, __NR_ioctl, 0, input, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.result > 0)
		return -EPROTO;
	if (resp.result < 0 || cmd == SIOCSIFFLAGS || cmd == SIOCSIFADDR ||
	    cmd == SIOCSIFNETMASK)
		return resp.len ? -EPROTO : resp.result;
	if (resp.arg != 2 || resp.len > capacity ||
	    (cmd != SIOCETHTOOL && resp.len != sizeof(struct ifreq)))
		return -EPROTO;
	return copy_to_user(arg, slot->data, resp.len) ? -EFAULT : 0;
}

static long guest_rtentry(struct binding *b, struct ukn_slot *slot,
			  const unsigned long *args)
{
	struct rtentry *rt = (struct rtentry *)slot->data;
	struct ukn_response resp;
	u32 total = sizeof(*rt);
	int err;

	BUILD_BUG_ON(sizeof(struct rtentry) + IFNAMSIZ > UKN_DATA_SIZE);
	if (copy_from_user(rt, (void __user *)args[2], sizeof(*rt)))
		return -EFAULT;
	if (rt->rt_dev) {
		err = copy_bounded_path((char *)slot->data + sizeof(*rt), IFNAMSIZ,
					(unsigned long)rt->rt_dev);
		if (err < 0)
			return err;
		rt->rt_dev = (char __user *)1UL;
		total += err;
	}
	err = exchange_pull(b, UKN_SYSCALL, __NR_ioctl, 0, total, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.len || resp.result > 0)
		return -EPROTO;
	return resp.result;
}

/* Only the guest owns sockets and namespaces. As for ordinary files, the
 * host pins a placeholder for the request and never calls a host socket
 * operation or follows a guest namespace descriptor.
 */
static bool socket_call(u32 nr)
{
	switch (nr) {
	case __NR_socket:
	case __NR_accept:
	case __NR_accept4:
	case __NR_bind:
	case __NR_listen:
	case __NR_connect:
	case __NR_getsockname:
	case __NR_getpeername:
	case __NR_shutdown:
	case __NR_sendto:
	case __NR_recvfrom:
	case __NR_setsockopt:
	case __NR_getsockopt:
	case __NR_setns:
		return true;
	default:
		return false;
	}
}

static int read_socket_address(struct ukn_sock *sock, unsigned long address, int length)
{
	if (length < 0 || length > sizeof(sock->addr))
		return -EINVAL;
	sock->addrlen = length;
	if (length && copy_from_user(sock->addr, (void __user *)address, length))
		return -EFAULT;
	return 0;
}

/* Match net/socket.c move_addr_to_user: inspect the caller's length only
 * after the operation succeeds. A short buffer receives the prefix and
 * the true length, even if zero bytes were requested.
 */
static int write_socket_address(struct ukn_slot *slot, unsigned long address,
				unsigned long length)
{
	int __user *lenp = (int __user *)length;
	int actual = READ_ONCE(slot->sock.addrlen);
	int len;

	if (actual < 0 || actual > sizeof(slot->sock.addr))
		return -EPROTO;
	if (get_user(len, lenp))
		return -EFAULT;
	if (len < 0)
		return -EINVAL;
	len = min(len, actual);
	if (len && copy_to_user((void __user *)address, slot->sock.addr, len))
		return -EFAULT;
	return put_user(actual, lenp);
}

/* Socket options use slot->data only, capped at UKN_DATA_SIZE. */
static int prepare_socket(struct ukn_slot *slot, u32 nr, const unsigned long *args,
			  u32 *in_len)
{
	struct ukn_sock *sock = &slot->sock;
	const char __user *opt = (const char __user *)args[3];
	int len;

	*in_len = 0;
	memset(sock, 0, sizeof(*sock));
	switch (nr) {
	case __NR_connect:
	case __NR_bind:
		return read_socket_address(sock, args[1], args[2]);
	case __NR_sendto:
		if (args[4])
			return read_socket_address(sock, args[4], args[5]);
		break;
	case __NR_getsockopt:
		if (get_user(len, (int __user *)args[4]))
			return -EFAULT;
		if (len < 0)
			return -EINVAL;
		sock->addrlen = min_t(int, len, UKN_DATA_SIZE);
		break;
	case __NR_setsockopt:
		len = args[4];
		if (len < 0 || len > UKN_DATA_SIZE)
			return -EINVAL;
		sock->addrlen = len;
		if (len && copy_from_user(slot->data, opt, len))
			return -EFAULT;
		if (args[1] == SOL_SOCKET && (args[2] == SO_ATTACH_FILTER ||
					      args[2] == SO_ATTACH_REUSEPORT_CBPF)) {
			struct sock_fprog *prog = (void *)slot->data;
			size_t bytes;

			if (len != sizeof(*prog) || !prog->len || prog->len > BPF_MAXINSNS)
				return -EINVAL;
			bytes = prog->len * sizeof(struct sock_filter);
			if (copy_from_user(prog + 1, prog->filter, bytes))
				return -EFAULT;
			prog->filter = NULL;
			len += bytes;
		}
		*in_len = len;
		break;
	}
	return 0;
}

static long socket_option_out(struct ukn_slot *slot, const unsigned long *args,
			      const struct ukn_response *resp, int capacity)
{
	char __user *opt = (char __user *)args[3];

	if (resp->len > capacity || (resp->len && resp->arg != 3))
		return -EPROTO;
	if (resp->len && copy_to_user(opt, slot->data, resp->len))
		return -EFAULT;
	return put_user((int)resp->len, (int __user *)args[4]);
}

static int socket_copy(struct binding *b, struct ukn_slot *slot, u32 nr,
		       const unsigned long *args, struct ukn_response *resp, long *available)
{
	bool send = nr == __NR_sendto;
	void __user *buf = (void __user *)args[1];
	size_t len = resp->len;
	long copied = 0;

	if (resp->action != (send ? UKN_COPY_IN : UKN_CHECK_OUT) ||
	    resp->arg != 1 || len > args[2] || len > UKN_DATA_SIZE)
		return -EPROTO;
	if (len) {
		if (!access_ok(buf, len)) {
			copied = -EFAULT;
		} else if (send) {
			copied = len - copy_from_user(slot->data, buf, len);
		} else {
			/* EAGAIN, short receives and TCP MSG_TRUNC must not
			 * modify any unreturned bytes in the caller's buffer.
			 */
			copied = len - fault_in_safe_writeable(buf, len);
		}
		if (!copied)
			copied = -EFAULT;
	}
	*available = copied;
	if (send && copied > 0)
		return exchange_pull(b, UKN_COPIED, nr, copied, copied, resp);
	return exchange_scalar(b, UKN_COPIED, nr, copied, resp);
}

/* Even an empty datagram goes through COPIED. Its receive can block and
 * the caller may still need the sender address. MSG_TRUNC can return a
 * larger UDP packet length, or consume TCP bytes without copying data.
 */
static long socket_io(struct binding *b, struct ukn_slot *slot, u32 nr,
		      const unsigned long *args, struct ukn_response *resp, u32 prepared)
{
	void __user *buf = (void __user *)args[1];
	long copied = prepared;
	int err;

	if (!copied) {
		err = socket_copy(b, slot, nr, args, resp, &copied);
		if (err)
			return err;
	}
	if (resp->action != UKN_RETURN || (resp->result < 0 && resp->len))
		return -EPROTO;
	if (nr == __NR_sendto) {
		if (resp->len || (resp->result > 0 && resp->result > copied))
			return -EPROTO;
		if (resp->result == -EPIPE && !(args[3] & MSG_NOSIGNAL))
			send_sig(SIGPIPE, current, 0);
		return resp->result;
	}
	if (resp->result < 0)
		return resp->result;
	if (resp->len > resp->result ||
	    (resp->len && (resp->arg != 1 || resp->len > copied)) ||
	    (!(args[3] & MSG_TRUNC) && resp->len != resp->result))
		return -EPROTO;
	if (resp->len && copy_to_user(buf, slot->data, resp->len))
		return -EFAULT;
	if (args[4]) {
		if (b->xfer_phase != XFER_PUSHED)
			return -EPROTO;
		err = write_socket_address(slot, args[4], args[5]);
		if (err)
			return err;
	}
	return resp->result;
}

static const struct file_operations mapping_fops;

/* The host address must name a writable, unsplit /dev/kwumem range in
 * this session. Hold its VMA file until the guest finishes pinning it.
 */
static int prepare_umem(struct binding *b, struct ukn_slot *slot, u32 len,
			struct file **hold)
{
	struct ukn_umem_range range;
	struct guest_mapping *map;
	struct vm_area_struct *vma;
	struct xdp_umem_reg reg = {};
	int ret = -EFAULT;

	if (len < offsetofend(struct xdp_umem_reg, flags))
		return -EINVAL;
	memcpy(&reg, slot->data, min_t(size_t, len, sizeof(reg)));
	if (!reg.len || !PAGE_ALIGNED(reg.addr))
		return -EINVAL;

	mmap_read_lock(current->mm);
	vma = vma_lookup(current->mm, reg.addr);
	if (!vma || reg.len > vma->vm_end - reg.addr || !(vma->vm_flags & VM_WRITE))
		goto out;
	if (!vma->vm_file || vma->vm_file->f_op != &mapping_fops) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	map = vma->vm_file->private_data;
	if (!map->umem || map->session != b->session || vma->vm_pgoff < map->first_pgoff)
		goto out;
	range.offset = ((u64)(vma->vm_pgoff - map->first_pgoff) << PAGE_SHIFT) +
		       reg.addr - vma->vm_start;
	*hold = get_file(vma->vm_file);
	memcpy(slot->sock.addr, &range, sizeof(range));
	memcpy(slot->data, &map->token, sizeof(map->token));
	ret = 0;
out:
	mmap_read_unlock(current->mm);
	return ret;
}

static long guest_socket(struct binding *b, struct ukn_slot *slot, u32 nr,
			 const unsigned long *args, struct stream_io *io)
{
	struct ukn_response resp;
	u32 in_len = 0, prepared = 0;
	struct xt_counters __user *counters = NULL;
	u32 counter_bytes = 0;
	int capacity, err;
	struct file *umem = NULL;

	if (nr != __NR_socket) {
		io->placeholder = guest_file(b, args[0]);
		if (!io->placeholder)
			return -EBADF;
	}
	err = prepare_socket(slot, nr, args, &in_len);
	if (err)
		return err;
	capacity = slot->sock.addrlen;
	if (nr == __NR_setsockopt && (int)args[1] == SOL_IP && (int)args[2] == IPT_SO_SET_REPLACE) {
		struct ipt_replace *r = (void *)slot->data;

		if (in_len < sizeof(*r) || !r->num_counters ||
		    r->num_counters > UKN_DATA_SIZE / sizeof(*counters))
			return -EINVAL;
		counter_bytes = r->num_counters * sizeof(*counters);
		counters = r->counters;
		if (!access_ok(counters, counter_bytes) || !counters)
			return -EFAULT;
		r->counters = NULL;
	}
	if (nr == __NR_sendto || nr == __NR_recvfrom) {
		prepared = prepare_resident_io(slot, args, nr == __NR_sendto);
		if (nr == __NR_sendto)
			in_len = prepared;
	}
	if (nr == __NR_setsockopt && (int)args[1] == SOL_XDP &&
	    (int)args[2] == XDP_UMEM_REG) {
		err = prepare_umem(b, slot, in_len, &umem);
		if (err)
			return err;
	}
	err = exchange_prepared(b, nr, 0, prepared, in_len, &resp);
	if (umem)
		fput(umem);
	if (err)
		return err;
	if (resp.action == UKN_INSTALL_FD) {
		bool cloexec = (nr == __NR_socket && (args[1] & SOCK_CLOEXEC)) ||
			       (nr == __NR_accept4 && (args[3] & SOCK_CLOEXEC));

		return install_descriptor(b, nr, args, io->placeholder, NULL, cloexec, NULL);
	}
	if ((nr == __NR_sendto || nr == __NR_recvfrom) &&
	    (prepared || resp.action != UKN_RETURN))
		return socket_io(b, slot, nr, args, &resp, prepared);
	if (counter_bytes && !resp.result) {
		if (resp.action != UKN_RETURN || resp.arg != 3 || resp.len != counter_bytes)
			return -EPROTO;
		return copy_to_user(counters, slot->data, counter_bytes) ? -EFAULT : 0;
	}
	if (resp.action != UKN_RETURN || (resp.len && nr != __NR_getsockopt))
		return -EPROTO;
	if (resp.result < 0)
		return resp.result;
	if (resp.result || nr == __NR_socket || is_accept_call(nr))
		return -EPROTO;
	if (nr == __NR_getsockopt)
		return socket_option_out(slot, args, &resp, capacity);
	if (nr == __NR_getsockname || nr == __NR_getpeername) {
		if (b->xfer_phase != XFER_PUSHED)
			return -EPROTO;
		return write_socket_address(slot, args[1], args[2]);
	}
	return 0;
}
#endif
