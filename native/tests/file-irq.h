/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Forced include for kwfile.o on the fault-injection kernel only. */
#include <linux/completion.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>

static bool kw_test_early;
static bool kw_test_fallback;
static DECLARE_WAIT_QUEUE_HEAD(kw_test_delivered);

static int __init kw_test_file_fallback(char *arg)
{
	kw_test_fallback = arg && !strcmp(arg, "1");
	return 1;
}
__setup("kwfile.test_fallback=", kw_test_file_fallback);

/* Force multiple failed orders for the same read and write. */
static inline void *kw_test_file_buffer(size_t size, gfp_t flags)
{
	if (kw_test_fallback && size > 32768) {
		pr_notice("TEST file allocation rejected %zu\n", size);
		return NULL;
	}
	return kmalloc(size, flags);
}
#undef kmalloc
#define kmalloc(size, flags) kw_test_file_buffer(size, flags)

static int __init kw_test_file_param(char *arg)
{
	kw_test_early = arg && !strcmp(arg, "1");
	return 1;
}
__setup("kwfile.test_early=", kw_test_file_param);

#define request_irq(irq, fn, flags, name, data) ({			\
	int __rc;							\
	if (kw_test_early || kw_test_fallback)				\
		__rc = request_irq(irq, fn, flags, name, data);		\
	else {								\
		pr_notice("TEST file IRQ installation rejected\n");	\
		__rc = -EOPNOTSUPP;					\
	}								\
	__rc;								\
})

/* Delay the task at a separate barrier until the real IRQ work item
 * has delivered the result. Do not consume the completion here.
 */
#define complete(c) do {				\
	complete(c);					\
	wake_up_all(&kw_test_delivered);		\
} while (0)
#define wait_for_completion_interruptible(c) ({				\
	if (wait_event_timeout(kw_test_delivered, completion_done(c), 5 * HZ)) \
		pr_notice("TEST file completion before wait\n");		\
	wait_for_completion_interruptible(c);				\
})
