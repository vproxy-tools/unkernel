/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "unkernel.h"
#include "uk_host_syscall.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/resource.h>
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); exit(1); \
} } while (0)
#include "test_event.h"
#include "kwsock.h"
#include "socket_ring.h"

#define SLOT(type, field, offset) UK_STATIC_ASSERT(offsetof(type, field) == offset, #field " offset")
SLOT(uk_syscall_table_t, attach, 8);
SLOT(uk_syscall_table_t, request_stop, 16);
SLOT(uk_syscall_table_t, detach, 24);
SLOT(uk_syscall_table_t, socket, 32);
SLOT(uk_syscall_table_t, file, 40);
SLOT(uk_socket_syscalls_t, create, 8);
SLOT(uk_socket_syscalls_t, accept, 16);
SLOT(uk_socket_syscalls_t, close, 24);
SLOT(uk_socket_syscalls_t, bind, 32);
SLOT(uk_socket_syscalls_t, listen, 40);
SLOT(uk_socket_syscalls_t, connect, 48);
SLOT(uk_socket_syscalls_t, getname, 56);
SLOT(uk_socket_syscalls_t, shutdown, 64);
SLOT(uk_socket_syscalls_t, send, 72);
SLOT(uk_socket_syscalls_t, recv, 80);
SLOT(uk_socket_syscalls_t, readable_bytes, 88);
SLOT(uk_socket_syscalls_t, getopt, 96);
SLOT(uk_socket_syscalls_t, setopt, 104);
SLOT(uk_socket_syscalls_t, arm, 112);
SLOT(uk_socket_syscalls_t, ring, 120);
SLOT(uk_file_syscalls_t, open, 16);
SLOT(uk_file_syscalls_t, create, 24);
SLOT(uk_file_syscalls_t, close, 32);
SLOT(uk_file_syscalls_t, read, 40);
SLOT(uk_file_syscalls_t, write, 48);
SLOT(uk_file_syscalls_t, truncate, 56);
SLOT(uk_file_syscalls_t, fsync, 64);
SLOT(uk_file_syscalls_t, readdir, 72);
SLOT(uk_file_syscalls_t, stat, 80);
SLOT(uk_file_syscalls_t, readlink, 88);
SLOT(uk_file_syscalls_t, access, 96);
SLOT(uk_file_syscalls_t, chmod, 104);
SLOT(uk_file_syscalls_t, chown, 112);
SLOT(uk_file_syscalls_t, mkdir, 120);
SLOT(uk_file_syscalls_t, unlink, 128);
SLOT(uk_file_syscalls_t, rename, 136);
SLOT(uk_file_syscalls_t, chdir, 144);
SLOT(uk_file_syscalls_t, getcwd, 152);
SLOT(uk_file_syscalls_t, symlink, 160);
SLOT(uk_file_syscalls_t, ring, 168);
SLOT(uk_file_syscalls_t, cancel, 176);
#undef SLOT

#define PROBE(name, code) \
    static int64_t probe_##name(void *ctx, uk_syscall_req_t *r) \
    { (void)ctx; CHECK(r->op == code); return -code; }
PROBE(create, 1)
PROBE(accept, 2)
PROBE(close, 3)
PROBE(bind, 4)
PROBE(listen, 5)
PROBE(connect, 6)
PROBE(getname, 7)
PROBE(shutdown, 8)
PROBE(send, 9)
PROBE(recv, 10)
PROBE(readable_bytes, 11)
PROBE(arm, 14)
#undef PROBE

static int64_t probe_ring(void *ctx, uk_syscall_req_t *r)
{
    (void)ctx;
    CHECK(r->op == 15 && r->len == (r->output ? sizeof(struct uk_socket_ring) : 0));
    return r->output ? 0 : -15;
}

static int64_t probe_getopt(void *ctx, uk_syscall_req_t *r)
{
    (void)ctx;
    CHECK(r->op == UK_HOST_SOCKET_OP_GETOPT);
    CHECK(r->size == sizeof(*r) && !r->args.socket.flags && !r->args.socket.value);
    if (!r->len)
        return -12;
    CHECK(!r->input && r->output && r->len == 3);
    memcpy(r->output, "ok", 2);
    r->result.socket.copied = r->args.socket.option ? 4 : 2;
    return 0;
}

static int64_t probe_setopt(void *ctx, uk_syscall_req_t *r)
{
    (void)ctx;
    CHECK(r->op == UK_HOST_SOCKET_OP_SETOPT);
    CHECK(r->size == sizeof(*r) && !r->args.socket.flags && !r->args.socket.value);
    if (!r->len)
        return -13;
    CHECK(!r->output && r->input && r->len == 3);
    CHECK(!memcmp(r->input, "ok!", 3));
    return -13; /* A policy denial must survive byte transport. */
}

static struct {
    uk_syscall_env_t env;
    int attach, stop, detach, notify, fail, file;
    unsigned calls[2], opens, reads, writes, chmods, chowns, renames;
    struct uk_socket_ring *net;
    struct uk_file_ring *files;
    uint8_t *base;
    uint64_t size;
} logbook;

static int32_t attach(const uk_syscall_env_t *env, void **ctx)
{
    CHECK(env->groups == (logbook.file ? UK_SYSCALL_FILE : UK_SYSCALL_SOCKET));
    CHECK(env->struct_size == sizeof(*env));
    logbook.attach++;
    env->raise_irq(env->cookie, ~0U);
    CHECK(!logbook.notify);
    if (logbook.fail)
        return -12;
    logbook.env = *env;
    *ctx = &logbook;
    return 0;
}

static void stop(void *ctx)
{
    CHECK(ctx == &logbook && !logbook.stop && !logbook.detach);
    logbook.stop++;
}

static void detach(void *ctx)
{
    CHECK(ctx == &logbook && logbook.stop == 1 && !logbook.detach);
    logbook.detach++;
}

static void notify(void *ctx)
{
    (void)ctx;
    logbook.notify++;
}

static int64_t file_operation(void *ctx, uk_syscall_req_t *r)
{
    CHECK(ctx == &logbook && r->size == sizeof(*r));
    CHECK(r->group == UK_SYSCALL_FILE);
    if (r->op == UK_HOST_FILE_OP_WRITE) {
        CHECK(r->file_buffer.handle && r->file_buffer.release);
        const struct uk_file_target *t = &r->args.file.target[0];
        CHECK(t->target_kind == UK_HOST_FILE_TARGET_TOKEN && t->token == 0x1234567800000001ULL);
        CHECK(!r->output && r->input && r->len == 4 && !memcmp(r->input, "leaf", 4));
        CHECK(r->args.file.flags == (UK_FILE_APPEND | UK_FILE_UPDATE_POS));
        CHECK(++logbook.writes <= 2);
        return -13;
    }
    CHECK(!r->input);
    if (r->op == UK_HOST_FILE_OP_RENAME) {
        const struct uk_file_target *t = r->args.file.target;
        CHECK(!r->len && !r->output && r->args.file.flags == UK_FILE_NOREPLACE);
        CHECK(t[0].dir_token == 0x1234567800000002ULL && t[1].dir_token == 0x1234567800000001ULL);
        for (int i = 0; i < 2; ++i) {
            CHECK(t[i].target_kind == UK_HOST_FILE_TARGET_PATH && t[i].path_len == 4);
            CHECK((uintptr_t)t[i].path - (uintptr_t)logbook.base >= logbook.size);
            CHECK(!memcmp(t[i].path, i ? "dest" : "leaf", 5));
        }
        CHECK(++logbook.renames <= 2);
        return -13;
    }
    if (r->op == UK_HOST_FILE_OP_CHMOD) {
        const struct uk_file_target *t = &r->args.file.target[0];
        CHECK(t->target_kind == UK_HOST_FILE_TARGET_PATH && t->dir_token == 0x1234567800000002ULL);
        CHECK(t->path_len == 4 && !memcmp(t->path, "leaf", 5));
        CHECK(!r->len && !r->output && r->args.file.mode == 04755);
        CHECK(r->args.file.flags == UK_FILE_NOFOLLOW && ++logbook.chmods <= 2);
        return -13;
    }
    if (r->op == UK_HOST_FILE_OP_CHOWN) {
        const struct uk_file_target *t = &r->args.file.target[0];
        CHECK(t->target_kind == UK_HOST_FILE_TARGET_TOKEN && t->token == 0x1234567800000001ULL);
        CHECK(!r->len && !r->output && !r->args.file.flags && ++logbook.chowns <= 2);
        CHECK(r->args.file.uid == UINT32_MAX && r->args.file.gid == 0x80000001U);
        return -13;
    }
    if (r->op == UK_HOST_FILE_OP_READ) {
        const struct uk_file_target *t = &r->args.file.target[0];
        CHECK(t->target_kind == UK_HOST_FILE_TARGET_TOKEN && t->token == 0x1234567800000001ULL);
        CHECK(r->output && !t->path && !t->dir_token && r->len == 64 * 1024);
        CHECK(r->file_buffer.handle && r->file_buffer.release);
        CHECK((uintptr_t)r->output - (uintptr_t)logbook.base <= logbook.size - r->len);
        CHECK(r->args.file.offset == 0x10000000dULL && ++logbook.reads <= 2);
        return -13;
    }
    if (r->op == UK_HOST_FILE_OP_OPEN) {
        const struct uk_file_target *t = &r->args.file.target[0];
        CHECK(t->target_kind == UK_HOST_FILE_TARGET_PATH && t->dir_token == 0x1234567800000002ULL);
        CHECK(t->path_len == 4 && !memcmp(t->path, "leaf", 5));
        CHECK((uintptr_t)t->path - (uintptr_t)logbook.base >= logbook.size);
        CHECK(!r->args.file.flags && ++logbook.opens <= 2);
        return -13;
    }
    if (r->op == UK_HOST_FILE_OP_RING) {
        CHECK(!logbook.files && !r->request_id && r->output && r->len == sizeof(*logbook.files));
        CHECK((uintptr_t)r->output - (uintptr_t)logbook.base <= logbook.size - r->len);
        logbook.files = r->output;
        return 0;
    }
    if (r->op == UK_HOST_FILE_OP_CANCEL) {
        CHECK(r->request_id == 73 + logbook.calls[1]++);
        return -114;
    }
    CHECK(r->op == UK_HOST_FILE_OP_GETCWD && r->len == UK_FILE_MAX_INLINE && !r->output);
    CHECK(r->args.file.target[0].target_kind == UK_HOST_FILE_TARGET_TOKEN);
    CHECK(r->args.file.target[0].token == 0x1234567800000002ULL);
    CHECK(r->request_id == 73 + logbook.calls[0]++);
    CHECK(logbook.files);
    struct uk_ring_state *s = &logbook.files->state;
    uint32_t tail = uk_a_load_acq_u32(&s->tail);
    CHECK(uk_a_load_acq_u32(&s->head) == tail);
    logbook.files->entries[tail % UK_RING_CAPACITY].reply =
        (struct uk_file_completion){.request_id = r->request_id, .result = -34};
    uk_a_store_rel_u32(&s->tail, tail + 1);
    CHECK(uk_a_and_u32(&s->armed, 0) == 1);
    logbook.env.raise_irq(logbook.env.cookie, ~0U);
    return 0;
}

static int64_t operation(void *ctx, uk_syscall_req_t *r)
{
    CHECK(ctx == &logbook && r->size == sizeof(*r));
    CHECK(r->group == UK_SYSCALL_SOCKET && r->args.socket.value >= 0 && r->args.socket.value < 2);
    if (r->op == UK_HOST_SOCKET_OP_RING) {
        CHECK(!logbook.net && r->output && r->len == sizeof(*logbook.net));
        logbook.net = r->output;
        return 0;
    }
    CHECK(logbook.net);
    unsigned id = (unsigned)r->args.socket.value;
    ++logbook.calls[id];
    switch (r->op) {
    case UK_HOST_SOCKET_OP_CREATE:
        r->result.socket.token = 0x100000001ULL + id;
        return 0;
    case UK_HOST_SOCKET_OP_SEND:
        CHECK((r->input != NULL) == (r->len != 0) && !r->output);
        return (int64_t)r->len;
    case UK_HOST_SOCKET_OP_RECV:
        if (r->token) {
            CHECK(!r->input && !r->output && !r->len);
            r->result.socket = (struct uk_socket_result){
                .seq = 2, .token = UINT64_MAX, .copied = 1, .packet_len = 1, .value = 1
            };
            return -11;
        }
        CHECK(r->output && !r->input);
        r->result.socket.copied = (uint32_t)r->len + 1;
        return 0;
    case UK_HOST_SOCKET_OP_ARM: {
        CHECK(r->token == 0x100000001ULL + id && r->args.socket.flags == (UK_SOCKET_IN | UK_SOCKET_OUT));
        r->result.socket.seq = 1;
        r->result.socket.mask = UK_SOCKET_OUT;
        struct uk_ring_state *s = &logbook.net->state;
        uint32_t tail = uk_a_load_acq_u32(&s->tail);
        CHECK(uk_a_load_acq_u32(&s->head) == tail);
        for (unsigned i = 0; i < 2; ++i) {
            logbook.net->entries[(tail + i) % UK_RING_CAPACITY] = (struct uk_host_socket_event){
                .kind = UK_HOST_SOCKET_EVENT_READY, .mask = UK_SOCKET_IN | UK_SOCKET_OUT,
                .token = r->token + 2 * i, .seq = 3, .edges = UK_SOCKET_IN
            };
            uk_a_store_rel_u32(&s->tail, tail + i + 1);
            CHECK(uk_a_and_u32(&s->armed, 0) == (i ? 0u : 1u));
            if (!i)
                logbook.env.raise_irq(logbook.env.cookie, ~0U);
        }
        return 0;
    }
    default:
        CHECK(0);
    }
    return -1;
}

static uk_vm_t *create(const uk_config_t *cfg, const uk_syscall_table_t *table, int success)
{
    char err[256] = {0};
    uk_vm_t *vm = uk_create_with_syscalls(cfg, table, err, sizeof(err));
    if (!vm && success)
        fprintf(stderr, "%s\n", err);
    CHECK(success ? vm != NULL : vm == NULL && err[0]);
    return vm;
}

static void run(uk_vm_t *vm, int fatal)
{
    for (int i = 0; i < 1000000; ++i) {
        uk_exit_t e = uk_resume(vm);
        if (e.kind == UK_EXIT_YIELD)
            continue;
        if (e.exit_code)
            fprintf(stderr, "probe exit %d%s\n", e.exit_code, fatal ? " (expected -38)" : "");
        CHECK(fatal ? e.kind == UK_EXIT_ERROR && e.exit_code == -38 :
                      e.kind == UK_EXIT_HALT && e.exit_code == 0);
        uk_destroy(vm);
        return;
    }
    CHECK(0);
}

static struct {
    uint8_t *base;
    uint64_t size, rw;
    char log[131072];
    size_t used;
    const char *input;
    event_t wake;
} console;

static int64_t output(void *ud, uint64_t src, uint64_t len)
{
    (void)ud;
    CHECK(src >= 65536 && src <= console.size && len <= console.size - src);
    CHECK(len < sizeof(console.log) - console.used);
    memcpy(console.log + console.used, console.base + src, (size_t)len);
    console.used += (size_t)len;
    fwrite(console.base + src, 1, (size_t)len, stdout);
    fflush(stdout);
    return (int64_t)len;
}

static void panic_output(void *ud, uint64_t src, uint64_t len)
{
    output(ud, src, len);
}

static int64_t input(void *ud, uint64_t dst, uint64_t len)
{
    (void)ud;
    CHECK(dst >= console.rw && dst <= console.size && len <= console.size - dst);
    size_t n = strlen(console.input);
    if (n > len)
        n = (size_t)len;
    memcpy(console.base + dst, console.input, n);
    console.input += n;
    return (int64_t)n;
}

static void wake(void *ud)
{
    (void)ud;
    signal_event(&console.wake);
}

static uint64_t now_ms(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
#endif
}

#include "isolation.h"

static void linux_probe(const char *image, const char *initrd, uint32_t cpus, const char *probe,
                        uk_syscall_table_t table, int32_t (*inspect)(void *, uint64_t),
                        int32_t (*monitor)(void *), int32_t (*fail_start)(void *, int32_t),
                        int32_t (*count)(void *, uint64_t), int32_t (*starts)(void *, uint32_t))
{
    uk_host_ops_t ops = {
        .notify = wake, .console_write = output, .console_read = input, .panic_write = panic_output
    };
    char cmdline[128];
    const char *extra = !strcmp(probe, "early-close") ? "kwsock.test_close=1 " : "";
#ifdef __linux__
    if (!strcmp(probe, "options"))
        extra = "KW_TEST_LINUX_HOST=1 ";
#endif
    snprintf(cmdline, sizeof(cmdline), "console=hvc0 rdinit=/usr/bin/kwsock-test %s-- %s", extra, probe);
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = cpus, .memory_bytes = 512ULL << 20,
        .kernel_path = image, .initrd_path = initrd, .ops = &ops,
        .cmdline = cmdline
    };
    memset(&console, 0, sizeof(console));
    console.input = "";
    init_event(&console.wake);
    kwsock_register(&table, table.socket, inspect, monitor, fail_start, count, starts, &ops, probe);
    uk_vm_t *vm = create(&cfg, &table, 1);
    console.base = uk_arena_retain(vm, &console.size, &console.rw);
    CHECK(console.base);
    uint64_t end = now_ms() + 60000;
    int missed_icmp = 0;
    for (;;) {
        uk_exit_t e = uk_resume(vm);
        if (e.kind == UK_EXIT_HALT) {
            missed_icmp = !strcmp(probe, "unreachable") && strstr(console.log, "kwsock unreachable TIMEOUT");
            CHECK((missed_icmp || !e.exit_code) && strstr(console.log, "canary OK"));
            CHECK(cpus == 1 || strstr(console.log, cpus == 4 ? "Brought up 1 node, 4 CPUs" :
                                                               "Brought up 1 node, 2 CPUs"));
            break;
        }
        CHECK(e.kind == UK_EXIT_IDLE || e.kind == UK_EXIT_YIELD);
        uint64_t now = now_ms();
        CHECK(now < end);
        const char *reply = kwsock_ack(console.log, e.kind == UK_EXIT_IDLE);
        if (reply)
            console.input = reply;
        if (*console.input)
            uk_raise_irq_mask(vm, 1U << 1);
        else if (e.kind == UK_EXIT_IDLE) {
            int ms = (int)(end - now);
            if (e.timeout_ns >= 0 && e.timeout_ns < ms * 1000000LL)
                ms = (int)((e.timeout_ns + 999999) / 1000000);
            wait_for(&console.wake, ms);
        }
    }
    uk_destroy(vm);
    uk_arena_release(console.base);
    finish(&console.wake);
    if (missed_icmp)
        exit(75); /* Retry this round in udp.py. */
    kwsock_verify(console.log, cpus);
    printf("PASS Linux cpus=%u %s\n", cpus, probe);
}

static void provider_irq(void *ctx, uint32_t mask)
{
    CHECK(mask == (1U << UK_IRQ_SOCK));
    signal_event(ctx);
}

static void wait_for_detach(uint32_t (*contexts)(void))
{
    /* A callback may still own a context after its VM was destroyed. */
    uint64_t deadline = now_ms() + 5000;
    while (contexts()) {
        CHECK(now_ms() < deadline);
#ifdef _WIN32
        Sleep(1);
#else
        struct timespec delay = {0, 1000000};
        nanosleep(&delay, NULL);
#endif
    }
}

static void socket_contexts(const uk_syscall_table_t *host, uint32_t (*contexts)(void))
{
    wait_for_detach(contexts);
    event_t ready;
    init_event(&ready);
    uk_syscall_req_t init = {
        .size = sizeof(init), .group = UK_SYSCALL_SOCKET, .op = UK_HOST_SOCKET_OP_RING,
        .len = sizeof(struct uk_socket_ring)
    };
    uk_syscall_env_t env = {
        .struct_size = sizeof(env),
        .groups = UK_SYSCALL_SOCKET, .raise_irq = provider_irq, .cookie = &ready
    };
    uk_syscall_req_t req = {
        .size = sizeof(req), .group = UK_SYSCALL_SOCKET,
        .op = UK_HOST_SOCKET_OP_CREATE, .args.socket = {.addr.family = 2, .type = 2, .protocol = 17}
    };
    uk_syscall_req_t release = {
        .size = sizeof(release),
        .group = UK_SYSCALL_SOCKET, .op = UK_HOST_SOCKET_OP_CLOSE
    };
    /* Exceed the former process budget even on desktops with a low
     * descriptor limit, where each pair also used two reservations. */
    enum { NCTX = 65, BATCH = 5 };
    unsigned batch = BATCH;
#ifndef _WIN32
    struct rlimit limit;
    CHECK(!getrlimit(RLIMIT_NOFILE, &limit));
    if (limit.rlim_cur < NCTX * BATCH + 32)
        batch = 2;
#endif
    void *ctx[NCTX];
    struct uk_socket_ring rings[NCTX] = {0};
    uint64_t tokens[NCTX * BATCH];
    unsigned used = 0;
    for (unsigned i = 0; i < NCTX; ++i) {
        CHECK(!host->attach(&env, &ctx[i]));
        rings[i].state.armed = 1;
        init.output = &rings[i];
        CHECK(!host->socket->ring(ctx[i], &init));
        CHECK(host->socket->create(ctx[i], &req) == -115 && wait_for(&ready, 10000));
        expect_init(&rings[i]);
        for (unsigned j = 0; j < batch; ++j) {
            CHECK(!host->socket->create(ctx[i], &req));
            uint64_t token = req.result.socket.token;
            CHECK(token && token != UINT64_MAX);
            for (unsigned k = 0; k < used; ++k)
                CHECK(token != tokens[k]);
            tokens[used++] = token;
        }
        CHECK(sockets.inspect(ctx[i], 0) == (int)batch);
    }
    CHECK(contexts() == NCTX);
    release.token = tokens[used - 1];
    CHECK(host->socket->close(ctx[0], &release) == -9);
    void *owner = ctx[NCTX - 1];
    CHECK(!host->socket->close(owner, &release));
    CHECK(!host->socket->create(owner, &req) && req.result.socket.token != release.token);
    CHECK(host->socket->close(owner, &release) == -9);
    CHECK(sockets.inspect(owner, req.result.socket.token) == (int)batch);
    for (unsigned i = 0; i < NCTX; ++i) {
        host->request_stop(ctx[i]);
        CHECK(host->socket->create(ctx[i], &req) == -108);
        host->detach(ctx[i]);
    }
    wait_for_detach(contexts);
    finish(&ready);
    printf("PASS %u sockets across %d contexts, stale and foreign tokens, stop and forced cleanup\n",
           used, NCTX);
}

int main(int argc, char **argv)
{
    int split = argc == 5 && !strcmp(argv[4], "--split-udp");
    int icmp = argc == 5 && !strcmp(argv[4], "--udp-unreachable");
    if (argc != 3 && argc != 4 && !icmp && !split && !(argc == 5 && !strcmp(argv[4], "--dns"))) {
        fprintf(stderr, "usage: uk_socket_test "
                "{syscall.elf old-kernel.elf | up.elf smp.elf base.cpio [--split-udp|--udp-unreachable] "
                "| up.elf base.cpio --irq-fail "
                "| up.elf smp.elf dns.cpio --dns}\n");
        return 2;
    }
    uk_syscall_table_t table;
    CHECK(uk_host_syscalls_init(&table, sizeof(table) - 1) < 0);
    CHECK(!uk_host_syscalls_init(&table, sizeof(table)) && !table.socket && !table.file);
    if (argc >= 4) {
        CHECK(!uk_host_syscalls_init_all(&table));
        table.file = NULL;
        int32_t (*inspect)(void *, uint64_t) = uk_host_socket_inspect;
        int32_t (*monitor)(void *) = uk_host_socket_monitor;
        int32_t (*starts)(void *, uint32_t) = uk_host_socket_starts;
        int32_t (*fail_start)(void *, int32_t) = uk_host_socket_fail_start;
        int32_t (*count)(void *, uint64_t) = uk_host_socket_connect_count;
        if (icmp) {
            for (uint32_t cpus = 1; cpus <= 2; ++cpus)
                linux_probe(argv[cpus], argv[3], cpus, "unreachable", table, inspect,
                            monitor, fail_start, count, starts);
            return 0;
        }
        if (argc == 5 && !split) {
            for (uint32_t cpus = 1; cpus <= 2; ++cpus) {
                linux_probe(argv[cpus], argv[3], cpus, "interfaces", table, inspect,
                            monitor, fail_start, count, starts);
                linux_probe(argv[cpus], argv[3], cpus, "dns", table, inspect,
                            monitor, fail_start, count, starts);
            }
            return 0;
        }
        if (!strcmp(argv[3], "--irq-fail")) {
            linux_probe(argv[1], argv[2], 1, "irq-fail", table, inspect, monitor, fail_start, count, starts);
            linux_probe(argv[1], argv[2], 1, "early-close", table, inspect, monitor, fail_start, count, starts);
            return 0;
        }
        sockets.inspect = inspect;
        sockets.monitor = monitor;
        sockets.starts = starts;
        iso_run((uk_config_t){ .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = 1,
                               .memory_bytes = 256ULL << 20, .kernel_path = argv[1],
                               .initrd_path = argv[3] }, table, uk_host_socket_contexts);
        for (uint32_t cpus = 1; cpus <= 4; cpus *= 2) {
            linux_probe(argv[cpus == 1 ? 1 : 2], argv[3], cpus, "smp", table, inspect,
                        monitor, fail_start, count, starts);
            if (cpus > 1)
                linux_probe(argv[2], argv[3], cpus, "order", table, inspect,
                            monitor, fail_start, count, starts);
        }
        const char *probes[] = {"ipv6", "exec", "netns", "options", "io",
                                split ? "datagram-data" : "datagram", "disabled", "arm-fail", "objects",
                                "udp-control", "udp-denied",
                                "udp", "events", "blocking", "epoll", "connect", "tcp", "close",
                                "listen-denied", "accept-denied", "server"};
        for (uint32_t cpus = 1; cpus <= 2; ++cpus) {
            for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); ++i)
                linux_probe(argv[cpus], argv[3], cpus, probes[i], table, inspect,
                            monitor, fail_start, count, starts);
            socket_contexts(&table, uk_host_socket_contexts);
        }
        return 0;
    }
    uk_host_ops_t ops = { .notify = notify };
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = 2, .memory_bytes = 64ULL << 20,
        .kernel_path = argv[1], .cmdline = "no", .ops = &ops
    };
    run(create(&cfg, NULL, 1), 0);
    run(create(&cfg, &table, 1), 0);
    table.socket = uk_host_socket_ops();
    cfg.cmdline = "builtin";
    run(create(&cfg, &table, 1), 0);

    uk_socket_syscalls_t mapping = {
        .struct_size = sizeof(mapping),
        .create = probe_create,
        .accept = probe_accept,
        .close = probe_close,
        .bind = probe_bind,
        .listen = probe_listen,
        .connect = probe_connect,
        .getname = probe_getname,
        .shutdown = probe_shutdown,
        .send = probe_send,
        .recv = probe_recv,
        .readable_bytes = probe_readable_bytes,
        .getopt = probe_getopt,
        .setopt = probe_setopt,
        .arm = probe_arm,
        .ring = probe_ring,
    };
    table.socket = &mapping;
    cfg.cmdline = "mapping";
    run(create(&cfg, &table, 1), 0);
    mapping.create = NULL;
    cfg.cmdline = "accept";
    run(create(&cfg, &table, 1), 0);

    uk_socket_syscalls_t net = { .struct_size = sizeof(net) };
    table = (uk_syscall_table_t){ .struct_size = sizeof(table), .socket = &net };
    cfg.cmdline = "no";
    run(create(&cfg, &table, 1), 0);
    table.attach = attach;
    table.request_stop = stop;
    table.detach = detach;
    uk_file_syscalls_t controls = { .struct_size = sizeof(controls), .cancel = file_operation };
    table.file = &controls;
    --controls.struct_size;
    create(&cfg, &table, 0);
    ++controls.struct_size;
    memset(&logbook, 0, sizeof(logbook));
    run(create(&cfg, &table, 1), 0);
    CHECK(!logbook.attach);
    controls.open = controls.read = controls.getcwd = controls.close = controls.ring = file_operation;
    controls.write = file_operation;
    controls.chmod = controls.chown = file_operation;
    controls.rename = file_operation;
    create(&cfg, &table, 0); /* no directory exports */
    uk_file_export_t roots[2] = {{.id = 1, .host_path = "."}, {.id = 1, .host_path = "."}};
    controls.exports = roots;
    controls.export_count = 2;
    create(&cfg, &table, 0); /* duplicate ids */
    controls.export_count = 1;
    logbook.file = 1;
    cfg.cmdline = "file";
    uk_vm_t *file_vm = create(&cfg, &table, 1);
    uint64_t rw;
    logbook.base = uk_arena_retain(file_vm, &logbook.size, &rw);
    CHECK(logbook.base);
    memset(&controls, 0, sizeof(controls));
    run(file_vm, 0);
    uk_arena_release(logbook.base);
    CHECK(logbook.opens == 2 && logbook.reads == 2 && logbook.writes == 2);
    CHECK(logbook.chmods == 2 && logbook.chowns == 2 && logbook.renames == 2);
    CHECK(logbook.attach == 1 && logbook.stop == 1 && logbook.detach == 1);
    CHECK(logbook.calls[0] == 2 && logbook.calls[1] == 2 && logbook.files);
    puts("PASS file registration, CPU 0/1, IRQ mask and ring GPA");
    memset(&logbook, 0, sizeof(logbook));
    table.file = uk_host_file_ops();
    net.create = net.recv = net.send = operation;
    create(&cfg, &table, 0);
    net.close = net.arm = net.ring = operation;
    table.struct_size--;
    create(&cfg, &table, 0);
    table.struct_size++;
    net.struct_size--;
    create(&cfg, &table, 0);
    net.struct_size++;
    uk_file_syscalls_t file = *uk_host_file_ops();
    table.file = &file;
    file.cancel = NULL;
    create(&cfg, &table, 0);
    table.file = NULL;
    table.detach = NULL;
    create(&cfg, &table, 0);
    table.detach = detach;
    cfg.nr_cpus = 1;
    cfg.kernel_path = argv[2];
    create(&cfg, &table, 0);
    CHECK(!logbook.attach);
    cfg.kernel_path = argv[1];
    logbook.fail = 1;
    create(&cfg, &table, 0);
    CHECK(logbook.attach == 1 && !logbook.stop && !logbook.detach);
    for (int mode = 0; mode < 3; ++mode) {
        memset(&logbook, 0, sizeof(logbook));
        cfg.cmdline = mode == 2 ? "error" : "yes";
        uk_vm_t *vm = create(&cfg, &table, 1);
        if (mode == 1) {
            uk_request_stop(vm);
            uk_request_stop(vm);
        }
        if (mode == 2)
            run(vm, 1);
        else
            uk_destroy(vm);
        CHECK(logbook.attach == 1 && logbook.stop == 1 && logbook.detach == 1);
    }
    memset(&logbook, 0, sizeof(logbook));
    cfg.nr_cpus = 2;
    cfg.cmdline = "yes";
    uk_vm_t *vm = create(&cfg, &table, 1);
    memset(&table, 0, sizeof(table));
    memset(&net, 0, sizeof(net));
    cfg.cmdline = "no";
    run(create(&cfg, NULL, 1), 0);
    logbook.notify = 0;
    run(vm, 0);
    CHECK(logbook.calls[0] == 6 && logbook.calls[1] == 6 && logbook.notify && logbook.net);
    CHECK(logbook.attach == 1 && logbook.stop == 1 && logbook.detach == 1);
    puts("PASS syscall registration, negotiation, CPU 0/1 dispatch, GPA validation and teardown");
    return 0;
}
