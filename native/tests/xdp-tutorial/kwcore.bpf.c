// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2026 unkernel contributors */
#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/* Deliberately different from both kernels. Only constants relocate. */
struct task_struct {
	void *stack;
	int pid;
};
struct file { int unused; };

const volatile int increment = 5;
int number = 3;
int offset, width, pid_offset, have_file, seen;
int short_len, long_len, bad_format;

SEC("xdp")
int layout(struct xdp_md *ctx)
{
	offset = bpf_core_field_offset(struct task_struct, stack);
	width = bpf_core_field_size(struct task_struct, stack);
	pid_offset = bpf_core_field_exists(struct task_struct, pid) ?
		bpf_core_field_offset(struct task_struct, pid) : -1;
	have_file = bpf_core_type_exists(struct file);
	number += increment;
	seen++;
	return XDP_PASS;
}

SEC("xdp")
int debug_log(struct xdp_md *ctx)
{
	short_len = bpf_printk("kw short %d", 37);
	long_len = bpf_printk("kw long %d/%d/%d/%d", 1, 2, 3, 4);
	bad_format = bpf_printk("kw bad %q", 0);
	return XDP_PASS;
}

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, int);
} sockets SEC(".maps");

SEC("sockops")
int established(struct bpf_sock_ops *ops)
{
	int op = ops->op;
	if (op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
	    op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
		return 1;
	struct bpf_sock *sk = ops->sk;
	if (sk && ops->is_fullsock) {
		int *v = bpf_sk_storage_get(&sockets, sk, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (v)
			*v = op;
	}
	return 1;
}

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, int);
} tasks SEC(".maps");

SEC("syscall")
int task_value(int *value)
{
	struct task_struct *task = bpf_get_current_task_btf();
	if (!*value)
		return bpf_task_storage_delete(&tasks, task);
	int *v = bpf_task_storage_get(&tasks, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!v)
		return -1;
	*v = *value;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
