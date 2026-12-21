/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Forced include for the kwsock.o fault-injection build only. */
#include <linux/completion.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <net/sock.h>
#include <asm/native.h>
#include <uk_runtime_abi.h>

static bool kw_test_close;
static bool kw_test_alloc;

static int __init kw_test_alloc_param(char *arg)
{
	kw_test_alloc = arg && !strcmp(arg, "1");
	return 1;
}
__setup("kwsock.test_alloc=", kw_test_alloc_param);

/* A distinctive length selects only the probe's send and receive
 * buffers. Keep all other allocations on their normal path. */
static inline void *kw_test_buffer(size_t size, gfp_t flags)
{
	if (kw_test_alloc && (size == 131109 || size == 131072 || size == 65536)) {
		pr_notice("TEST stream allocation rejected %zu\n", size);
		return NULL;
	}
	if (kw_test_alloc && size == 4093) {
		pr_notice("TEST socket buffer allocation rejected\n");
		return NULL;
	}
	return kmalloc(size, flags);
}
#undef kmalloc
#define kmalloc(size, flags) kw_test_buffer(size, flags)

static int __init kw_test_close_param(char *arg)
{
	kw_test_close = arg && !strcmp(arg, "1");
	return 1;
}
__setup("kwsock.test_close=", kw_test_close_param);

/* Split delivery at the reference taken by kwsock_find. The next ARM
 * runs after the peer has verified a fresh token on the reused fd. */
static struct sock *kwsock_find(u64 token);
static void kwsock_update(struct sock *sk, u64 seq, u32 mask, u32 edges);
static struct sock *kw_test_held;
static u64 kw_test_token;

static void kw_test_deliver(struct work_struct *work)
{
	struct sock *sk = kw_test_held;

	if (!sk) {
		kw_test_held = kwsock_find(kw_test_token);
		return;
	}
	if (sock_flag(sk, SOCK_DEAD) && !sk->sk_socket && !rcu_access_pointer(sk->sk_wq)) {
		kwsock_update(sk, U64_MAX, UK_SOCKET_IN, UK_SOCKET_IN);
		pr_notice("TEST delayed READY on orphan after reuse\n");
	}
	sock_put(sk);
	kw_test_held = NULL;
}
static DECLARE_WORK(kw_test_event, kw_test_deliver);

static s64 kw_test_host_socket(struct uk_host_socket_req *req)
{
	s64 rc = uk_host_socket(req);

	if (kw_test_close && !rc && req->op == UK_HOST_SOCKET_OP_ARM) {
		kw_test_token = req->token;
		schedule_work(&kw_test_event);
		flush_work(&kw_test_event);
	}
	return rc;
}
#define uk_host_socket(req) kw_test_host_socket(req)

#define request_irq(irq, fn, flags, name, data) ({		\
	int __rc;						\
	if (kw_test_close || kw_test_alloc)			\
		__rc = request_irq(irq, fn, flags, name, data);	\
	else {							\
		pr_notice("TEST IRQ installation rejected\n");	\
		__rc = -ENXIO;					\
	}							\
	__rc;							\
})

/* On UP the real IRQ work may otherwise only run once release sleeps.
 * Force the handoff before the releasing task first checks completion. */
#define wait_for_completion_killable(c) ({				\
	if (kw_test_close) {						\
		queue_work(kwsock_wq, &kwsock_work);			\
		flush_work(&kwsock_work);				\
		if (completion_done(c))					\
			pr_notice("TEST CLOSE_DONE before wait\n");	\
	}								\
	wait_for_completion_killable(c);					\
})
