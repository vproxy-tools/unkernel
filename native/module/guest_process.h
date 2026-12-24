/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_PROCESS_H
#define UKN_GUEST_PROCESS_H

#include <uapi/linux/wait.h>

/* Native children are real children of the calling host thread group.
 * Let Linux handle restart, WNOWAIT, rusage and user access. Never treat
 * a Guest descriptor or a runtime library as a pidfd.
 */
static bool notrace native_process_direct(struct binding *b, unsigned int nr, struct pt_regs *regs)
{
	unsigned long args[6];

	/* Linux limits setpgid to the caller and its own unexeced
	 * children, and refuses to join a group in another session.
	 */
	switch (nr) {
#ifdef __NR_getpgrp
	case __NR_getpgrp:
#endif
	case __NR_setpgid:
	case __NR_setsid:
	case __NR_wait4:
		return true;
	case __NR_getpgid:
	case __NR_getsid:
		syscall_get_arguments(current, regs, args);
		return (pid_t)args[0] == 0;
	case __NR_waitid:
		syscall_get_arguments(current, regs, args);
		return (int)args[0] != P_PIDFD;
	default:
		return false;
	}
}

struct waiter_target {
	u64 task;
	u32 slot, generation;
};

/* A leader can already have exited while a sibling is still running.
 * Check all live bindings in this launch tree under the session lock.
 * Waiters are guaranteed to be the sole active binding for their TGID.
 */
static bool native_family_member(struct binding *b, struct pid *tgid,
				 struct waiter_target *waiter)
{
	struct session *s = b->session;
	struct binding *other;
	bool found = false;

	spin_lock(&s->lock);
	list_for_each_entry(other, &s->members, member) {
		if (other->state == BIND_ACTIVE && other->family == b->family &&
		    other->tgid == tgid) {
			if (waiter && other->emu_waiter) {
				waiter->task = other->task;
				waiter->slot = other->slot;
				waiter->generation = other->generation;
			}
			found = true;
			break;
		}
	}
	spin_unlock(&s->lock);
	return found;
}

static bool native_process_query_call(unsigned int nr)
{
	return nr == __NR_getppid || nr == __NR_getpgid || nr == __NR_getsid;
}

/* Queries run locally without allocating a 68 KiB transport frame. */
static long native_process_query(struct binding *b, unsigned int nr, const unsigned long *args)
{
	struct pid *pid;
	struct task_struct *target;
	pid_t number;
	long ret = -ESRCH;

	if (nr == __NR_getppid) {
		rcu_read_lock();
		pid = task_tgid(rcu_dereference(current->real_parent));
		/* The launcher itself is outside the application's PID domain. */
		number = native_family_member(b, pid, NULL) ? pid_vnr(pid) : 0;
		rcu_read_unlock();
		return number;
	}
	number = args[0];
	if (number < 0)
		return -ESRCH;
	pid = find_get_pid(number);
	if (!pid)
		return -ESRCH;
	rcu_read_lock();
	target = pid_task(pid, PIDTYPE_PID);
	if (target && native_family_member(b, task_tgid(target), NULL))
		ret = pid_vnr(nr == __NR_getpgid ? task_pgrp(target) : task_session(target));
	rcu_read_unlock();
	put_pid(pid);
	return ret;
}

/* Keep the routing decision stable through local delivery, but never
 * hold signal_lock across a guest RPC. A waiter carries the original
 * child's host identity until the emulated process exits.
 */
static long signal_member(struct binding *b, struct pid *pid, const unsigned long *args)
{
	struct waiter_target waiter = { };
	int ret;

	mutex_lock(&b->session->signal_lock);
	ret = native_family_member(b, pid, &waiter) ? 0 : -ESRCH;
	if (!ret && !waiter.task)
		ret = kill_pid(pid, (int)args[1], 0);
	mutex_unlock(&b->session->signal_lock);
	if (waiter.task) {
		struct ukn_slot *slot = b->data;
		struct ukn_response resp;

		memset(slot->args, 0, sizeof(slot->args));
		slot->args[0] = waiter.slot;
		slot->args[1] = args[1];
		slot->args[2] = waiter.generation;
		ret = exchange_pull(b, UKN_SYSCALL, __NR_kill, waiter.task, 0, &resp);
		if (!ret)
			ret = resp.result;
	}
	return ret;
}

/* Snapshot each TGID once, even if several threads are bound. Never
 * pass a group number or a broadcast to the host signal API.
 */
static long signal_members(struct binding *b, pid_t number, const unsigned long *args)
{
	struct session *s = b->session;
	struct binding *other;
	struct pid **targets, *group;
	unsigned int cap, i, j, count = 0;
	int result = -ESRCH;
	bool self = false;

	if (number == INT_MIN)
		return -ESRCH;
	cap = max_t(unsigned int, 16U, READ_ONCE(s->member_count) + 1);
retry:
	targets = kvmalloc_array(cap, sizeof(*targets), GFP_KERNEL_ACCOUNT);
	if (!targets)
		return -ENOMEM;
	count = 0;
	self = false;
	rcu_read_lock();
	group = number < -1 ? find_get_pid(-number) : get_pid(task_pgrp(current));
	spin_lock(&s->lock);
	list_for_each_entry(other, &s->members, member) {
		if (other->state != BIND_ACTIVE || other->family != b->family)
			continue;
		if (number != -1 && (!group || task_pgrp(other->thread) != group))
			continue;
		if (other->tgid == b->tgid) {
			self = number != -1;
			continue;
		}
		for (j = 0; j < count; j++)
			if (targets[j] == other->tgid)
				break;
		if (j == count) {
			if (count + 1 >= cap) {
				spin_unlock(&s->lock);
				rcu_read_unlock();
				put_pid(group);
				for (i = 0; i < count; i++)
					put_pid(targets[i]);
				kvfree(targets);
				cap = min_t(unsigned int, cap * 2, s->task_limit + 1);
				goto retry;
			}
			targets[count++] = get_pid(other->tgid);
		}
	}
	spin_unlock(&s->lock);
	rcu_read_unlock();
	put_pid(group);

	/* Send to self last. A fatal signal can interrupt waiter RPCs. */
	if (self)
		targets[count++] = get_pid(b->tgid);
	for (i = 0; i < count; i++) {
		int err = signal_member(b, targets[i], args);

		put_pid(targets[i]);
		if (!err || result == -ESRCH)
			result = err;
		if (err == -EINTR && fatal_signal_pending(current)) {
			while (++i < count)
				put_pid(targets[i]);
			break;
		}
	}
	kvfree(targets);
	return result;
}

static long native_process_kill(struct binding *b, const unsigned long *args)
{
	pid_t number = args[0];
	struct pid *pid;
	long ret;

	if (!valid_signal((int)args[1]))
		return -EINVAL;
	if (number <= 0)
		return signal_members(b, number, args);
	pid = find_get_pid(number);
	if (!pid)
		return -ESRCH;
	ret = signal_member(b, pid, args);
	put_pid(pid);
	return ret;
}

#endif
