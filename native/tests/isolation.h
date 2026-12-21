/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Independent UP kernels can pause between IRQ and ring consumption. */
#pragma once
#include "isolation_table.h"

struct iso_vm {
    uk_vm_t *vm;
    uk_host_ops_t ops;
    uint8_t *base;
    uint64_t size;
    event_t wake;
    uk_atomic_i32_t notices;
    peer_fd_t listener, peer;
    char cmdline[128], log[65536];
    size_t used;
};
static struct iso_vm instances[2];

static void iso_notify(void *opaque)
{
    struct iso_vm *s = opaque;
    if (iso_source)
        CHECK(iso_source == &iso_trace[s - instances]);
    uk_a_inc_i32(&s->notices);
    signal_event(&s->wake);
}

static int64_t iso_output(void *opaque, uint64_t src, uint64_t len)
{
    struct iso_vm *s = opaque;
    CHECK(src >= 65536 && src <= s->size && len <= s->size - src);
    CHECK(len < sizeof(s->log) - s->used);
    memcpy(s->log + s->used, s->base + src, (size_t)len);
    s->used += (size_t)len;
    return (int64_t)len;
}

static void iso_boot(unsigned i, uk_config_t cfg, uk_syscall_table_t host)
{
    struct iso_vm *s = &instances[i];
    unsigned port;
    s->listener = tcp_bind(&port);
    CHECK(!listen(s->listener, 1));
    snprintf(s->cmdline, sizeof(s->cmdline), "console=hvc0 rdinit=/usr/bin/kwsock-test -- iso-%c-%u",
             'a' + i, port);
    s->ops = (uk_host_ops_t){ .notify = iso_notify, .console_write = iso_output, .user_data = s };
    cfg.ops = &s->ops;
    cfg.cmdline = s->cmdline;
    init_event(&s->wake);
    char error[256];
    uk_syscall_table_t table = iso_table(i, host);
    s->vm = uk_create_with_syscalls(&cfg, &table, error, sizeof(error));
    if (!s->vm)
        fprintf(stderr, "isolation %u: %s\n", i, error);
    CHECK(s->vm && !iso_irqs(i) && !uk_a_load_i32(&s->notices));
    memset(&table, 0, sizeof(table));
    iso_poison(i);
    uint64_t rw;
    s->base = uk_arena_retain(s->vm, &s->size, &rw);
    CHECK(s->base && rw < s->size);
}

static int iso_pending(struct iso_vm *s)
{
    uint64_t irq = uk_irq_word_offset(s->vm);
    CHECK(irq);
    return !!(uk_atomic_load_u32(s->vm, irq) & (1U << UK_IRQ_SOCK));
}

/* Stop only after the guest reply and the next blocked TCP read.
 * A spurious wakeup of an earlier read cannot advance this barrier. */
static void iso_drive(unsigned i, int replies)
{
    struct iso_vm *s = &instances[i];
    uint64_t end = now_ms() + 30000;
    for (;;) {
        uk_exit_t e = uk_resume(s->vm);
        uint64_t now = now_ms();
        if (e.kind == UK_EXIT_HALT || e.kind == UK_EXIT_ERROR || now >= end) {
            if (replies || e.kind != UK_EXIT_HALT || e.exit_code)
                fprintf(stderr, "isolation %u expected %d, got %d\n%s", i, replies, iso_replies(i), s->log);
            CHECK(!replies && e.kind == UK_EXIT_HALT && !e.exit_code);
            const char *peak = strstr(s->log, "native stack peak");
            CHECK(peak && strstr(peak, "canary OK") && !strstr(s->log, "kwsock FAIL"));
            char marker[64];
            snprintf(marker, sizeof(marker), "kwsock %s PASS", strstr(s->cmdline, "iso-"));
            CHECK(strstr(s->log, marker));
            printf("%s\n%shalt=0\n", marker, peak);
            return;
        }
        if (e.kind == UK_EXIT_YIELD)
            continue;
        CHECK(e.kind == UK_EXIT_IDLE);
        /* A synchronous connect can finish before its OUT edge arrives.
         * Consume that edge before attributing subsequent IRQs to the peer. */
        if (replies && iso_blocked_after(i) == replies &&
            uk_a_load_i32(&iso_trace[i].writable) && !iso_pending(s)) {
            CHECK(iso_waits(i) >= replies && iso_replies(i) == replies);
            return;
        }
        int ms = (int)(end - now);
        if (e.timeout_ns >= 0 && e.timeout_ns < ms * 1000000LL)
            ms = (int)((e.timeout_ns + 999999) / 1000000);
        wait_for(&s->wake, ms);
    }
}

static void iso_accept(unsigned i)
{
    struct iso_vm *s = &instances[i];
    tcp.listener = s->listener;
    tcp.fd = s->peer = tcp_accept(0);
    CHECK(!PEER_CLOSE(s->listener));
    tcp_expect(i ? "b" : "a", 1);
    iso_ready(i);
}

static void iso_send(unsigned i, const char *message)
{
    struct iso_vm *s = &instances[i];
    int before = iso_irqs(i), notices = uk_a_load_i32(&s->notices);
    CHECK(!iso_pending(s));
    tcp.fd = s->peer;
    tcp_write(message, 1);
    uint64_t end = now_ms() + 5000;
    while (uk_a_load_i32(&s->notices) == notices) {
        uint64_t now = now_ms();
        CHECK(now < end && wait_for(&s->wake, (int)(end - now)));
    }
    CHECK(iso_irqs(i) > before && iso_pending(s));
}

#ifdef UK_IOS
static void iso_busy(uk_config_t cfg, uk_syscall_table_t host)
{
    char error[256];
    CHECK(!uk_create_with_syscalls(&cfg, &host, error, sizeof(error)));
    CHECK(strstr(error, "kernel mapping busy"));
}
#else
static THREAD_FN iso_first(void *unused)
{
    (void)unused;
    iso_drive(0, 1);
    return 0;
}
#endif

static void iso_run(uk_config_t cfg, uk_syscall_table_t host, uint32_t (*contexts)(void))
{
    struct iso_vm *a = &instances[0], *b = &instances[1];
    CHECK(cfg.nr_cpus == 1 && contexts && !contexts());
#ifdef _WIN32
    WSADATA data;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &data));
#endif
    iso_boot(0, cfg, host);
#ifdef UK_IOS
    iso_drive(0, 1);
    iso_accept(0);
    iso_busy(cfg, host);
    CHECK(contexts() == 1);
    check_socket_resume();
    /* Events can arrive while the driver is suspended. Consume them
     * before measuring the IRQ for the next byte from the peer. */
    if (iso_pending(a))
        iso_drive(0, 1);
#else
    iso_boot(1, cfg, host);
    CHECK(a->base != b->base && contexts() == 2);
    thread_t thread;
#ifdef _WIN32
    thread = CreateThread(NULL, 0, iso_first, NULL, 0, NULL);
    CHECK(thread);
#else
    CHECK(!pthread_create(&thread, NULL, iso_first, NULL));
#endif
    iso_drive(1, 1);
#ifdef _WIN32
    CHECK(WaitForSingleObject(thread, 30000) == WAIT_OBJECT_0 && CloseHandle(thread));
#else
    CHECK(!pthread_join(thread, NULL));
#endif
    iso_accept(0);
    iso_accept(1);
    iso_distinct(0);
    int quiet = iso_irqs(1);
#endif
    iso_send(0, "1");
    iso_drive(0, 2);
    tcp_expect("A", 1);
#ifndef UK_IOS
    CHECK(iso_irqs(1) == quiet && !iso_pending(b));
    iso_send(1, "1");
    iso_drive(1, 2);
    tcp_expect("B", 1);
    quiet = iso_irqs(1);
#endif
    /* Leave a real READY queued in A. Retain its arena
     * across destruction to test the mapping lifetime separately. */
    iso_send(0, "!");
    uk_destroy(a->vm);
    iso_gone(0);
    CHECK(!PEER_CLOSE(a->peer));
    int stopped = uk_a_load_i32(&a->notices);
#ifdef UK_IOS
    iso_busy(cfg, host);
    CHECK(!contexts());
#else
    CHECK(iso_irqs(1) == quiet && !iso_pending(b));
#endif
    uk_arena_release(a->base);
#ifdef UK_IOS
    iso_boot(1, cfg, host);
    iso_drive(1, 1);
    iso_accept(1);
    iso_distinct(1);
    iso_send(1, "1");
    iso_drive(1, 2);
    tcp_expect("B", 1);
#endif
    CHECK(contexts() == 1);
    iso_send(1, "2");
    iso_drive(1, 3);
    tcp_expect("C", 1);
    iso_send(1, "3");
    iso_drive(1, 0);
    uk_destroy(b->vm);
    uk_arena_release(b->base);
    CHECK(!PEER_CLOSE(b->peer));
    iso_gone(0);
    iso_gone(1);
    CHECK(stopped == uk_a_load_i32(&a->notices) && !contexts());
    finish(&a->wake);
    finish(&b->wake);
#ifdef _WIN32
    CHECK(!WSACleanup());
#endif
#ifdef UK_IOS
    puts("PASS isolation mapping busy, retained arena and rebuild");
#else
    puts("PASS isolation concurrent VMs, socket growth, pending IRQ and teardown");
#endif
}
