/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_RIGHTS_H
#define UKN_GUEST_RIGHTS_H

#ifndef SCM_PIDFD
#define SCM_PIDFD 4
#endif

static void finish_pair(struct binding *b, struct guest_install *ops, unsigned int count,
			bool commit)
{
	struct runtime_files *rt = b->runtime;
	unsigned int i;

	if (!count)
		return;
	lock_fd_changes(rt);
	for (i = 0; i < count; i++)
		finish_install_locked(rt, &ops[i], commit);
	mutex_unlock(&rt->fd_lock);
}

static long guest_pair(struct binding *b, struct ukn_slot *slot, u32 nr,
		       const unsigned long *args)
{
	bool pipe = nr != __NR_socketpair;
	bool cloexec = pipe ? (nr == __NR_pipe2 && (args[1] & O_CLOEXEC)) :
			      !!(args[1] & SOCK_CLOEXEC);
	void __user *out = (void __user *)args[pipe ? 0 : 3];
	struct guest_install ops[2] = { { .cloexec = cloexec }, { .cloexec = cloexec } };
	struct ukn_response resp;
	unsigned int count = 0;
	int err, result, fd;

	err = exchange_pull(b, UKN_SYSCALL, nr, 0, 0, &resp);
	if (err || resp.action == UKN_RETURN)
		return err ?: resp.result;
	lock_fd_changes(b->runtime);
	for (count = 0; count < 2; count++) {
		fd = reserve_install(b, &ops[count], 0, false, NULL);
		if (fd < 0)
			break;
	}
	mutex_unlock(&b->runtime->fd_lock);
	if (count < 2) {
		finish_pair(b, ops, count, false);
		count = 0;
		err = exchange_scalar(b, UKN_HOST_RESULT, nr, fd, &resp);
		return err ?: resp.result;
	}
	{
		__u32 fds[2] = { ops[0].fd, ops[1].fd };

		memcpy(slot->data, fds, sizeof(fds));
		err = exchange_pull(b, UKN_HOST_RESULT, nr, 2, sizeof(fds), &resp);
	}
	if (!err && resp.action == UKN_PAIR_OUT) {
		int numbers[2] = { ops[0].fd, ops[1].fd };

		result = copy_to_user(out, numbers, sizeof(numbers)) ? -EFAULT : 0;
		err = exchange_scalar(b, UKN_HOST_RESULT, nr, result, &resp);
	}
	finish_pair(b, ops, count, !err && !resp.result);
	return err ?: resp.result;
}

/* Validate control messages directly in the aligned slot->msg.control buffer.
 * Native proxy rejects SCM_RIGHTS on send (EOPNOTSUPP) and rejects unexpected
 * SCM_RIGHTS / SCM_PIDFD on receive (EPROTO).
 */
static int check_control(const void *control, size_t len, bool receive)
{
	if (receive && len && len < sizeof(struct cmsghdr))
		return -EPROTO;
	while (len >= sizeof(struct cmsghdr)) {
		const struct cmsghdr *cmsg = control;
		size_t size = cmsg->cmsg_len;

		if (size < sizeof(*cmsg) || size > len)
			return receive ? -EPROTO : -EINVAL;
		if (cmsg->cmsg_level == SOL_SOCKET) {
			if (cmsg->cmsg_type == SCM_RIGHTS)
				return receive ? -EPROTO : -EOPNOTSUPP;
			if (receive && cmsg->cmsg_type == SCM_PIDFD)
				return -EPROTO;
		}
		/* The last cmsg need not have trailing alignment padding. */
		size = CMSG_ALIGN(size);
		if (size >= len)
			break;
		control += size;
		len -= size;
	}
	return 0;
}

static int control_input(struct ukn_msg *msg, const void __user *from, size_t len)
{
	BUILD_BUG_ON(offsetof(struct ukn_slot, msg.control) % __alignof__(struct cmsghdr));
	if (copy_from_user(msg->control, from, len))
		return -EFAULT;
	return check_control(msg->control, len, false);
}

static int control_output(const struct ukn_msg *msg, void __user *to, size_t len)
{
	int err;

	if (!len)
		return 0;
	err = check_control(msg->control, len, true);
	if (err)
		return err;
	return copy_to_user(to, msg->control, len) ? -EFAULT : 0;
}
#endif
