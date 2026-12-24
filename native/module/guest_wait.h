/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_WAIT_H
#define UKN_GUEST_WAIT_H

static long guest_epoll_control(struct binding *b, struct ukn_slot *slot, u32 nr,
				const unsigned long *args)
{
	struct ukn_response resp;
	bool cloexec = false;
	u32 input_len = 0;
	int err;

	BUILD_BUG_ON(sizeof(struct epoll_event) != (IS_ENABLED(CONFIG_X86_64) ? 12 : 16));
	BUILD_BUG_ON(sizeof(struct ukn_epoll_event) != 16);
	if (nr == __NR_epoll_ctl) {
		struct ukn_epoll_event *wire = (void *)slot->data;
		struct epoll_event event;

		if ((int)args[1] != EPOLL_CTL_DEL) {
			memset(wire, 0, sizeof(*wire));
			if (copy_from_user(&event, (void __user *)args[3], sizeof(event)))
				return -EFAULT;
			wire->events = (__force u32)event.events;
			wire->data = event.data;
			input_len = sizeof(*wire);
		}
	} else if (nr == __NR_epoll_create1) {
		if ((u32)args[0] & ~EPOLL_CLOEXEC)
			return -EINVAL;
		cloexec = !!(args[0] & EPOLL_CLOEXEC);
	} else if ((int)args[0] <= 0) {
		return -EINVAL;
	}
	err = exchange_pull(b, UKN_SYSCALL, nr, 0, input_len, &resp);
	if (err)
		return err;
	if (resp.action == UKN_INSTALL_FD)
		return install_descriptor(b, nr, args, NULL, NULL, cloexec, NULL);
	if (resp.action != UKN_RETURN || resp.len ||
	    (resp.result >= 0 && (nr != __NR_epoll_ctl || resp.result)))
		return -EPROTO;
	return resp.result;
}

static long guest_eventfd(struct binding *b, struct ukn_slot *slot, u32 nr,
			  const unsigned long *args)
{
	struct ukn_response resp;
	bool cloexec = false;
	int err;

	if (nr == __NR_eventfd2) {
		if ((u32)args[1] & ~(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE))
			return -EINVAL;
		cloexec = !!(args[1] & EFD_CLOEXEC);
	}
	err = exchange_pull(b, UKN_SYSCALL, nr, 0, 0, &resp);
	if (err)
		return err;
	if (resp.action == UKN_INSTALL_FD)
		return install_descriptor(b, nr, args, NULL, NULL, cloexec, NULL);
	if (resp.action != UKN_RETURN || resp.len || resp.result >= 0)
		return -EPROTO;
	return resp.result;
}

/* Both native ABIs have two signed 64-bit fields for timespec and timeval.
 * select alone supplies microseconds, which Linux normalizes into seconds
 * before validating the remaining fraction.
 */
struct wait_args {
	struct timespec64 __user *timeout;
	bool timeval;
	sigset_t __user *mask;
	size_t mask_size;
};

static int prepare_wait_time(struct ukn_wait *wait, struct wait_args *wa,
			     u32 nr, const unsigned long *args)
{
	struct timespec64 ts;
	int ms = -1;

	memset(wait, 0, sizeof(*wait));
	switch (nr) {
	case __NR_ppoll:
		wa->timeout = (void __user *)args[2];
		wa->mask = (void __user *)args[3];
		wa->mask_size = args[4];
		break;
	case __NR_pselect6:
		wa->timeout = (void __user *)args[4];
		if (args[5]) {
			struct {
				sigset_t __user *mask;
				size_t size;
			} pack;

			if (copy_from_user(&pack, (void __user *)args[5], sizeof(pack)))
				return -EFAULT;
			wa->mask = pack.mask;
			wa->mask_size = pack.size;
		}
		break;
	case __NR_epoll_pwait:
	case __NR_epoll_pwait2:
		if (nr == __NR_epoll_pwait2)
			wa->timeout = (void __user *)args[3];
		else
			ms = args[3];
		wa->mask = (void __user *)args[4];
		wa->mask_size = args[5];
		break;
#ifdef __NR_select
	case __NR_select:
		wa->timeval = true;
		wa->timeout = (void __user *)args[4];
		break;
#endif
#ifdef __NR_poll
	case __NR_poll:
		ms = args[2];
		break;
#endif
#ifdef __NR_epoll_wait
	case __NR_epoll_wait:
		ms = args[3];
		break;
#endif
	}
	if (ms >= 0) {
		wait->timed = 1;
		wait->sec = ms / MSEC_PER_SEC;
		wait->nsec = (ms % MSEC_PER_SEC) * NSEC_PER_MSEC;
	}
	if (!wa->timeout)
		return 0;
	if (copy_from_user(&ts, wa->timeout, sizeof(ts)))
		return -EFAULT;
	if (wa->timeval) {
		if (check_add_overflow(ts.tv_sec, ts.tv_nsec / USEC_PER_SEC, &ts.tv_sec))
			return -EINVAL;
		ts.tv_nsec = (ts.tv_nsec % USEC_PER_SEC) * NSEC_PER_USEC;
	}
	if (!timespec64_valid(&ts))
		return -EINVAL;
	wait->timed = 1;
	wait->sec = ts.tv_sec;
	wait->nsec = ts.tv_nsec;
	if (nr == __NR_epoll_pwait2 || (!ts.tv_sec && !ts.tv_nsec))
		wa->timeout = NULL;
	return 0;
}

/* sigprocmask is exported on both hosts. Like set_user_sigmask, exclude
 * the two unblockable signals. On EINTR the architecture's signal frame
 * must save the original mask while delivery still uses the temporary one.
 */
static int apply_wait_mask(const struct wait_args *wa)
{
	sigset_t mask;

	if (!wa->mask)
		return 0;
	if (wa->mask_size != sizeof(mask))
		return -EINVAL;
	if (copy_from_user(&mask, wa->mask, sizeof(mask)))
		return -EFAULT;
	sigdelsetmask(&mask, sigmask(SIGKILL) | sigmask(SIGSTOP));
	return sigprocmask(SIG_SETMASK, &mask, &current->saved_sigmask);
}

static void finish_guest_wait(const struct wait_args *wa, const struct ukn_wait *wait, long ret)
{
	struct timespec64 ts;

	if (wa->mask) {
		if (ret == -EINTR && signal_pending(current))
			set_restore_sigmask();
		else
			sigprocmask(SIG_SETMASK, &current->saved_sigmask, NULL);
	}
	if (!wa->timeout || (current->personality & STICKY_TIMEOUTS))
		return;
	ts.tv_sec = wait->sec;
	ts.tv_nsec = wa->timeval ? wait->nsec / NSEC_PER_USEC : wait->nsec;
	/* Linux permits a read-only timeout and keeps the wait result. */
	if (copy_to_user(wa->timeout, &ts, sizeof(ts)))
		return;
}

/* Null select sets retain their position in the payload. All length
 * checks use the private argument registers, never a mutable pool field.
 */
static int wait_input(struct ukn_slot *slot, enum wait_family family,
		      const unsigned long *args, u32 *in_len)
{
	u32 set_bytes, total_bytes, len;
	int i;

	*in_len = 0;
	switch (family) {
	case WAIT_POLL:
		BUILD_BUG_ON(sizeof(struct pollfd) != 8);
		if ((u32)args[1] > rlimit(RLIMIT_NOFILE) ||
		    !ukn_poll_bytes((u32)args[1], &len))
			return -EINVAL;
		if (len && copy_from_user(slot->data, (void __user *)args[0], len))
			return -EFAULT;
		*in_len = len;
		return len;
	case WAIT_SELECT:
		if (!ukn_select_bytes((int)args[0], &set_bytes, &total_bytes))
			return -EINVAL;
		memset(slot->data, 0, total_bytes);
		for (i = 0; set_bytes && i < 3; i++)
			if (args[i + 1] && copy_from_user(slot->data + i * set_bytes,
							  (void __user *)args[i + 1], set_bytes))
				return -EFAULT;
		*in_len = total_bytes;
		return total_bytes;
	case WAIT_EPOLL:
		if (!ukn_epoll_bytes((int)args[2], sizeof(struct epoll_event), NULL, &len))
			return -EINVAL;
		if (!access_ok((void __user *)args[1],
			       (size_t)(int)args[2] * sizeof(struct epoll_event)))
			return -EFAULT;
		return len;
	default:
		return -EINVAL;
	}
}

static long wait_output(struct ukn_slot *slot, enum wait_family family,
			const unsigned long *args, const struct ukn_response *resp, int bytes)
{
	const struct ukn_epoll_event *wire = (const void *)slot->data;
	struct epoll_event __user *events = (void __user *)args[1];
	const struct pollfd *pollfds = (const void *)slot->data;
	struct pollfd __user *out = (void __user *)args[0];
	long ret = resp->result;
	int i;

	if (resp->action != UKN_RETURN || resp->arg || resp->len > bytes)
		return -EPROTO;
	if (ret < 0) {
		if (resp->len)
			return -EPROTO;
		if (family != WAIT_POLL || ret != -EINTR)
			return ret;
	} else if (family != WAIT_EPOLL && resp->len != bytes) {
		return -EPROTO;
	}
	switch (family) {
	case WAIT_POLL:
		if (ret > (u32)args[1])
			return -EPROTO;
		/* Even an interrupted Linux poll clears revents. Do not write
		 * back descriptors or events that another thread may change.
		 */
		for (i = 0; i < (u32)args[1]; i++)
			if (put_user(ret < 0 ? 0 : pollfds[i].revents, &out[i].revents))
				return -EFAULT;
		break;
	case WAIT_SELECT:
		if (ret > 3 * (int)args[0])
			return -EPROTO;
		bytes /= 3;
		for (i = 0; bytes && i < 3; i++)
			if (args[i + 1] && copy_to_user((void __user *)args[i + 1],
							slot->data + i * bytes, bytes))
				return -EFAULT;
		break;
	case WAIT_EPOLL:
		if (resp->len % sizeof(*wire) || ret != resp->len / sizeof(*wire))
			return -EPROTO;
		for (i = 0; i < ret; i++)
			if (put_user((__force __poll_t)wire[i].events, &events[i].events) ||
			    put_user(wire[i].data, &events[i].data))
				return i ? i : -EFAULT;
		break;
	default:
		return -EINVAL;
	}
	return ret;
}

static long guest_wait(struct binding *b, struct ukn_slot *slot, u32 nr,
		       const unsigned long *args)
{
	enum wait_family family = wait_family(nr);
	struct wait_args wa = { };
	struct ukn_response resp;
	long ret;
	u32 in_len = 0;
	int bytes, err;

	err = prepare_wait_time(&slot->wait, &wa, nr, args);
	if (err)
		return err;
	err = apply_wait_mask(&wa);
	if (err)
		return err;
	bytes = wait_input(slot, family, args, &in_len);
	ret = bytes;
	if (bytes >= 0) {
		err = exchange_pull(b, UKN_SYSCALL, nr, 0, in_len, &resp);
		if (!err && wa.timeout && (resp.result >= 0 || resp.result == -EINTR) &&
		    b->xfer_phase != XFER_PUSHED)
			err = -EPROTO;
		ret = err ?: wait_output(slot, family, args, &resp, bytes);
	}
	finish_guest_wait(&wa, &slot->wait, ret);
	return ret;
}
#endif
