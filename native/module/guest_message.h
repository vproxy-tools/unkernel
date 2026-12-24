/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_MESSAGE_H
#define UKN_GUEST_MESSAGE_H

/* Both supported LP64 ABIs have the same msghdr, mmsghdr and cmsghdr.
 * A batch has one outstanding entry. Keep the user addresses private,
 * including the vector snapshot used for both faulting and copyout.
 */
struct message_entry {
	struct mmsghdr __user *user;
	struct user_msghdr header;
	size_t accessible;
	bool send, batch;
	u32 flags;
};

static long message_input(struct binding *b, struct message_entry *entry, struct stream_io *io,
			  struct ukn_slot *slot, unsigned long base)
{
	struct user_msghdr *hdr = &entry->header;
	struct ukn_msg *msg = &slot->msg;
	unsigned long address;
	ssize_t size;
	size_t len;

	BUILD_BUG_ON(sizeof(*hdr) != 56 || sizeof(*entry->user) != 64 ||
		     sizeof(struct cmsghdr) != 16);
	memset_after(msg, 0, timeout);
	if (check_add_overflow(base, b->messages.done * sizeof(*entry->user), &address))
		return -EFAULT;
	entry->user = (struct mmsghdr __user *)address;
	if (copy_from_user(hdr, &entry->user->msg_hdr, sizeof(*hdr)))
		return -EFAULT;
	msg->flags = hdr->msg_flags;
	msg->addrlen = -1;
	if (hdr->msg_name) {
		int n = min_t(int, hdr->msg_namelen, sizeof(msg->addr));

		if (n < 0)
			return -EINVAL;
		msg->addrlen = n;
		if (entry->send && n && copy_from_user(msg->addr, hdr->msg_name, n))
			return -EFAULT;
	}
	if (hdr->msg_iovlen > UIO_MAXIOV)
		return -EMSGSIZE;
	/* proxy() frees the last imported array on all exit paths. */
	kfree(io->allocated);
	io->allocated = io->fast;
	size = import_iovec(entry->send ? ITER_SOURCE : ITER_DEST, hdr->msg_iov,
			    hdr->msg_iovlen, ARRAY_SIZE(io->fast), &io->allocated, &io->iter);
	if (size < 0)
		return size;
	msg->size = size;
	if (entry->send && hdr->msg_controllen > sizeof(msg->control))
		return -ENOBUFS;
	len = min_t(size_t, hdr->msg_controllen, sizeof(msg->control));
	/* Bad ancillary storage can truncate control data without losing the
	 * payload. Do not zero unreturned bytes while checking the prefix.
	 */
	if (!entry->send && len) {
		if (access_ok(hdr->msg_control, len))
			len -= fault_in_safe_writeable(hdr->msg_control, len);
		else
			len = 0;
		hdr->msg_controllen = len;
	}
	msg->control_len = len;
	if (entry->send && len) {
		int err = control_input(msg, hdr->msg_control, len);

		if (err)
			return err;
	}

	len = min_t(size_t, size, UKN_DATA_SIZE);
	if (entry->send)
		entry->accessible = copy_from_iter(slot->data, len, &io->iter);
	else
		entry->accessible = len - fault_in_iov_iter_writeable(&io->iter, len);
	if (len && !entry->accessible)
		return -EFAULT;
	return entry->accessible;
}

static int message_receive(struct message_entry *entry, struct stream_io *io,
			   const struct ukn_slot *slot, long length, u32 copied)
{
	const struct user_msghdr *hdr = &entry->header;
	struct user_msghdr __user *out = &entry->user->msg_hdr;
	const struct ukn_msg *msg = &slot->msg;
	int addrlen = READ_ONCE(msg->addrlen);
	u32 control = READ_ONCE(msg->control_len);
	u32 flags = READ_ONCE(msg->flags);
	int err;

	/* MSG_TRUNC can report the entire UDP packet or discard TCP bytes.
	 * Only copied bytes are present in the payload in either case.
	 */
	if (copied > entry->accessible || copied > length ||
	    (!(entry->flags & MSG_TRUNC) && copied != length) ||
	    control > hdr->msg_controllen || control > sizeof(msg->control) ||
	    (hdr->msg_name && (addrlen < 0 || addrlen > sizeof(msg->addr))))
		return -EPROTO;
	if (copied && copy_to_iter(slot->data, copied, &io->iter) != copied)
		return -EFAULT;
	err = control_output(msg, hdr->msg_control, control);
	if (err)
		return err;
	if (hdr->msg_name) {
		int len = min(addrlen, hdr->msg_namelen);

		if ((len && copy_to_user(hdr->msg_name, msg->addr, len)) ||
		    put_user(addrlen, &out->msg_namelen))
			return -EFAULT;
	}
	if (put_user(flags, &out->msg_flags) || put_user(control, &out->msg_controllen))
		return -EFAULT;
	return 0;
}

static int message_output(struct message_progress *progress, struct message_entry *entry,
			  struct stream_io *io, const struct ukn_slot *slot)
{
	long length = READ_ONCE(slot->msg.result);
	u32 copied = READ_ONCE(slot->msg.copied);
	int err;

	if (length < 0 || length > INT_MAX)
		return -EPROTO;
	if (entry->send) {
		if (copied || length > entry->accessible)
			return -EPROTO;
	} else {
		err = message_receive(entry, io, slot, length, copied);
		if (err)
			return err;
	}
	/* Linux counts an mmsg entry only after msg_len has been stored. */
	if (entry->batch && put_user(length, &entry->user->msg_len))
		return -EFAULT;
	progress->last_length = length;
	progress->done++;
	return 0;
}

static long guest_message(struct binding *b, struct ukn_slot *slot, u32 nr,
			  const unsigned long *args, struct stream_io *io)
{
	struct timespec64 __user *timeout = nr == __NR_recvmmsg ? (void __user *)args[4] : NULL;
	struct message_progress *progress = &b->messages;
	struct message_entry entry = {
		.send = nr == __NR_sendmsg || nr == __NR_sendmmsg,
		.batch = nr == __NR_sendmmsg || nr == __NR_recvmmsg,
	};
	struct ukn_response resp;
	struct timespec64 ts;
	u32 type = UKN_SYSCALL, in_len = 0;
	u8 req_flags = UKN_REQ_PULL;
	long result = 0;

	entry.flags = args[entry.batch ? 3 : 2];
	if (entry.flags & BIT(31)) /* MSG_CMSG_COMPAT is not a native ABI flag. */
		return -EINVAL;
	memset(&slot->msg, 0, sizeof(slot->msg));
	if (timeout) {
		if (copy_from_user(&ts, timeout, sizeof(ts)))
			return -EFAULT;
		if (!timespec64_valid(&ts))
			return -EINVAL;
		slot->msg.timeout.timed = 1;
		slot->msg.timeout.sec = ts.tv_sec;
		slot->msg.timeout.nsec = ts.tv_nsec;
	}
	io->placeholder = guest_file(b, args[0]);
	if (!io->placeholder)
		return -EBADF;
	*progress = (struct message_progress) { .limit = entry.batch ? (u32)args[2] : 1 };
	if (nr == __NR_sendmmsg)
		progress->limit = min_t(u32, progress->limit, UIO_MAXIOV);

	for (;;) {
		int err = exchange_req(b, type, nr, result, req_flags, 0, in_len, 0, &resp);

		if (err)
			return err;
		if (resp.action == UKN_RETURN)
			break;
		if (resp.action == UKN_MSG_IN) {
			result = message_input(b, &entry, io, slot, args[1]);
			progress->prepared = true;
			if (result >= 0) {
				req_flags = UKN_REQ_PULL;
				in_len = entry.send ? (u32)result : 0;
			} else {
				req_flags = 0;
				in_len = 0;
			}
		} else {
			result = message_output(progress, &entry, io, slot);
			progress->prepared = false;
			req_flags = 0;
			in_len = 0;
		}
		type = UKN_HOST_RESULT;
	}
	/* A later EPIPE still raises SIGPIPE after a partial sendmmsg. */
	if (entry.send && !(entry.flags & MSG_NOSIGNAL) &&
	    (resp.result == -EPIPE || (entry.batch && resp.result > 0 &&
				       READ_ONCE(slot->msg.result) == -EPIPE)))
		send_sig(SIGPIPE, current, 0);
	if (timeout && resp.result > 0) {
		if (b->xfer_phase != XFER_PUSHED)
			return -EPROTO;
		ts.tv_sec = slot->msg.timeout.sec;
		ts.tv_nsec = slot->msg.timeout.nsec;
		if (!timespec64_valid(&ts))
			return -EPROTO;
		if (copy_to_user(timeout, &ts, sizeof(ts)))
			return -EFAULT;
	}
	return resp.result;
}
#endif
