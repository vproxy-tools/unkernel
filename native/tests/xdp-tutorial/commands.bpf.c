// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2026 unkernel contributors */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_USER_RINGBUF);
	__uint(max_entries, 65536);
} requests SEC(".maps");

int stop, flags, result, seen, errors, busy, entered;
volatile int hold;
int owner_cpu, contender_cpu;

static long wait_other(__u32 i, void *ctx)
{
	return !hold || bpf_ktime_get_ns() >= *(__u64 *)ctx;
}

static long consume(struct bpf_dynptr *sample, void *ctx)
{
	struct { __u32 seq, value; __u64 check; } msg = {};
	if (bpf_dynptr_read(&msg, sizeof(msg), sample, 0, 0) ||
	    msg.seq != seen + 1 || msg.value != msg.seq * 37 ||
	    msg.check != (0x1234567800000000ULL | msg.seq))
		errors++;
	seen++;
	if (hold) {
		/* Bound both the wait time and the number of iterations. */
		__u64 deadline = bpf_ktime_get_ns() + 250000000;
		owner_cpu = bpf_get_smp_processor_id();
		entered = 1;
		bpf_loop(1 << 22, wait_other, &deadline, 0);
	}
	return !!stop;
}

SEC("socket")
int drain(struct __sk_buff *ctx)
{
	int n = bpf_user_ringbuf_drain(&requests, consume, 0, flags);
	if (n == -16) {
		contender_cpu = bpf_get_smp_processor_id();
		busy++;
		hold = 0;
	} else {
		result = n;
	}
	return ctx->len;
}

extern int bpf_dynptr_from_xdp(struct xdp_md *, __u64, struct bpf_dynptr *) __ksym;
extern int bpf_dynptr_from_skb(struct __sk_buff *, __u64, struct bpf_dynptr *) __ksym;

__u32 summary[2];
static __always_inline int digest(struct bpf_dynptr *ptr, int slot)
{
	__u32 words[2];
	if (bpf_dynptr_read(words, sizeof(words), ptr, 14, 0))
		return -1;
	summary[slot] = words[0] ^ words[1];
	return 0;
}

SEC("xdp")
int read_frame(struct xdp_md *ctx)
{
	struct bpf_dynptr ptr;
	if (bpf_dynptr_from_xdp(ctx, 0, &ptr) || digest(&ptr, 0))
		return XDP_DROP;
	return XDP_PASS;
}

SEC("tc")
int read_skb(struct __sk_buff *ctx)
{
	struct bpf_dynptr ptr;
	if (bpf_dynptr_from_skb(ctx, 0, &ptr) || digest(&ptr, 1))
		return 2;
	return 0;
}

/* libbpf compares BTF kinds for kfunc signatures. No kernel
 * fields are accessed, so opaque struct definitions suffice. */
struct bpf_sock_addr_kern {};
struct task_struct {};
struct cgroup {};
extern void *bpf_cast_to_kern_ctx(void *) __ksym;
extern int bpf_sock_addr_set_sun_path(struct bpf_sock_addr_kern *, const __u8 *, __u32) __ksym;

int bad_len, rewritten;
SEC("cgroup/connect_unix")
int rewrite(struct bpf_sock_addr *ctx)
{
	struct bpf_sock_addr_kern *sa = bpf_cast_to_kern_ctx(ctx);
	const __u8 path[] = "/run/new";
	bad_len = bpf_sock_addr_set_sun_path(sa, path, 0);
	rewritten = bpf_sock_addr_set_sun_path(sa, path, sizeof(path));
	return !rewritten;
}

struct {
	__uint(type, BPF_MAP_TYPE_CGRP_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} groups SEC(".maps");

extern struct cgroup *bpf_cgroup_from_id(__u64) __ksym;
extern void bpf_cgroup_release(struct cgroup *) __ksym;
extern struct task_struct *bpf_task_from_pid(__s32) __ksym;
extern void bpf_task_release(struct task_struct *) __ksym;

__u64 cgid;
int pid, erase, has_task, has_group, removed;
SEC("tc")
int references(struct __sk_buff *ctx)
{
	if (!pid)
		pid = (__u32)bpf_get_current_pid_tgid();
	struct task_struct *t = bpf_task_from_pid(pid);
	has_task = !!t;
	if (t)
		bpf_task_release(t);
	struct cgroup *c = bpf_cgroup_from_id(cgid);
	has_group = !!c;
	if (!c)
		return 0;
	if (erase) {
		removed = bpf_cgrp_storage_delete(&groups, c);
	} else {
		__u64 *value = bpf_cgrp_storage_get(&groups, c, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (value)
			*value += 37;
	}
	bpf_cgroup_release(c);
	return 0;
}

SEC("?tc")
int missing_release(struct __sk_buff *ctx)
{
	return !!bpf_task_from_pid(pid);
}

char LICENSE[] SEC("license") = "GPL";
