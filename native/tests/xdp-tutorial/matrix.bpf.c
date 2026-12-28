// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2026 unkernel contributors */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

__u64 input, sum, quotient, old, counter, shifted;
__u32 low, branch, tail_hits, loops, visits, fired;
int timer_result, timer_step, timer_op;

static __noinline __u64 calculate(__u64 a, __u64 b)
{
	if (a >> 63)
		branch |= 1;
	else
		branch |= 2;
	quotient = a / b;
	shifted = a >> (b & 63);
	low = (__u32)a + (__u32)b;
	return a + b;
}

SEC("tc")
int math(struct __sk_buff *ctx)
{
	unsigned char *p = (void *)(long)ctx->data;
	if ((void *)(p + 31) > (void *)(long)ctx->data_end)
		return 2;
	__u64 a = *(__u64 *)(p + 15), b = *(__u64 *)(p + 23);
	input = a;
	sum = calculate(a, b);
	old = __sync_fetch_and_add(&counter, b);
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} targets SEC(".maps");

SEC("tc")
int dest(struct __sk_buff *ctx)
{
	tail_hits++;
	return 0;
}

static __noinline int dispatch(struct __sk_buff *ctx)
{
	bpf_tail_call(ctx, &targets, 0);
	/* Keep the fallback dynamic so clang retains the call result. */
	return ctx->len >> 5;
}

SEC("?tc")
int mixed(struct __sk_buff *ctx)
{
	int rc = dispatch(ctx);
	return rc | 1;
}

static long count_loop(__u32 i, void *ctx)
{
	loops += i;
	return 0;
}

SEC("?tc")
int loop_test(struct __sk_buff *ctx)
{
	return bpf_loop(8, count_loop, NULL, 0) == 8 ? 0 : 2;
}

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, int);
	__type(value, __u32);
} entries SEC(".maps");

static long visit(void *map, int *key, __u32 *value, void *ctx)
{
	visits += *key + 1;
	return 0;
}

SEC("?tc")
int each(struct __sk_buff *ctx)
{
	return bpf_for_each_map_elem(&entries, visit, NULL, 0) == 4 ? 0 : 2;
}

struct timer_value { struct bpf_timer timer; };
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, int);
	__type(value, struct timer_value);
} timers SEC(".maps");

static int expire(void *map, int *key, struct timer_value *v)
{
	__sync_fetch_and_add(&fired, 1);
	return 0;
}

SEC("?tc")
int timer_test(struct __sk_buff *ctx)
{
	int key = 0;
	struct timer_value *v = bpf_map_lookup_elem(&timers, &key);
	if (!v)
		return 2;
	if (timer_op) {
		/* Cancel drops the callback reference. Rebind before rearming. */
		if (timer_op == 2 && bpf_timer_set_callback(&v->timer, expire))
			return 2;
		timer_result = bpf_timer_start(&v->timer, 5000000000ULL, 0);
		if (!timer_result && timer_op == 1)
			timer_result = bpf_timer_cancel(&v->timer);
		return 0;
	}
	timer_step = 1;
	int err = bpf_timer_init(&v->timer, &timers, 1);
	if (!err) {
		timer_step = 2;
		err = bpf_timer_set_callback(&v->timer, expire);
	}
	if (!err) {
		timer_step = 3;
		err = bpf_timer_start(&v->timer, 1000000, 0);
	}
	timer_result = err;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
