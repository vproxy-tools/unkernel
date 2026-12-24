/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_UKN_H
#define UKN_GUEST_UKN_H

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

/* With Direct Session Delegation, only UKN_CREATE on /proc/unkernel crosses
 * the parent Guest for permission validation. Once delegated, the child holds
 * a real Host session_fops runtime_fd whose read/write/poll/ioctl execute
 * locally in Host unkernel.ko with zero relay hops.
 */
static bool is_ukn_ioctl(u32 cmd)
{
	return cmd == UKN_CREATE;
}

/* Idempotent recognition of the exact canonical 64-bit architecture-lock
 * seccomp filter installed by native_spawn.c's launch(). Prevents redundant
 * BPF filter stacking across arbitrary nesting depths while remaining
 * fail-closed for arbitrary user filters.
 */
static bool is_canonical_arch_seccomp(const unsigned long *args)
{
	static const struct sock_filter canonical[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
#ifdef CONFIG_X86_64
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, __X32_SYSCALL_BIT, 0, 1),
#else
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
#endif
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog;
	struct sock_filter insns[ARRAY_SIZE(canonical)];

	if (current->seccomp.mode != SECCOMP_MODE_FILTER)
		return false;
	if ((int)args[0] != PR_SET_SECCOMP || args[1] != SECCOMP_MODE_FILTER || !args[2])
		return false;
	if (copy_from_user(&prog, (const void __user *)args[2], sizeof(prog)))
		return false;
	if (prog.len != ARRAY_SIZE(canonical) || !prog.filter)
		return false;
	if (copy_from_user(insns, prog.filter, sizeof(insns)))
		return false;
	return !memcmp(insns, canonical, sizeof(canonical));
}

static long guest_ukn_ioctl(struct binding *b, struct ukn_slot *slot,
			    const unsigned long *args, struct file *placeholder)
{
	struct ukn_config cfg;
	struct ukn_response resp;
	struct file *session_file;
	long ret;
	int err;

	if ((u32)args[1] != UKN_CREATE)
		return -ENOTTY;
	if (copy_from_user(&cfg, (const void __user *)args[2], sizeof(cfg)))
		return -EFAULT;
	slot->config = cfg;
	err = exchange_pull(b, UKN_SYSCALL, __NR_ioctl, 0, 0, &resp);
	if (err)
		return err;
	if (resp.action != UKN_DELEGATE_SESSION)
		return resp.len ? -EPROTO : resp.result;
	if (cfg.version != UKN_VERSION || cfg.reserved ||
	    !cfg.task_limit || cfg.task_limit > UKN_MAX_TASKS ||
	    !cfg.queue_limit || cfg.queue_limit > cfg.task_limit) {
		err = exchange_scalar(b, UKN_HOST_RESULT, __NR_ioctl, -EINVAL, &resp);
		return err ?: -EINVAL;
	}
	session_file = alloc_session_file(&cfg, b->session->quota);
	if (IS_ERR(session_file)) {
		long ferr = PTR_ERR(session_file);

		err = exchange_scalar(b, UKN_HOST_RESULT, __NR_ioctl, ferr, &resp);
		return err ?: ferr;
	}
	ret = install_descriptor(b, __NR_ioctl, args, placeholder, NULL, true, session_file);
	fput(session_file);
	return ret;
}

#endif
