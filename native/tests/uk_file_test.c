/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* One Native Linux VM per case. The file worker gate outlives the VM in stop. */
#include "../internal.h"
#include "uk_host_syscall.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "file FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); abort(); \
} } while (0)
#include "test_event.h"

static struct {
    uk_syscall_table_t host;
    int32_t (*inspect)(void *, uint32_t);
    int32_t (*gate)(void *, uint32_t);
    int32_t (*starts)(void *, uint32_t);
    uint32_t (*contexts)(void);
    uk_syscall_env_t env;
    void *ctx;
    const char *mode, *reply;
    uint32_t groups, stage;
    int blocked, ack, progress, proxy;
    uk_atomic_i32_t held, attached, stopped, detached;
    uk_atomic_i32_t notices, file_irqs, socket_irqs;
    uk_atomic_i32_t submitted, sent, received, would_block;
    struct uk_file_ring *ring, shadow;
    uint32_t initial_head;
    int consumed, setup;
    uk_syscall_fn open;
    uint8_t *base;
    uint64_t size, rw;
    size_t used;
    char log[131072];
    event_t wake, finished;
} test;

static int is_mode(const char *name) { return !strcmp(test.mode, name); }
static int socket_fault(void) { return !test.proxy && is_mode("fault"); }
static int socket_probe(void) { return socket_fault() || is_mode("alloc"); }
static int metric(uint32_t id) { return test.inspect(test.ctx, id); }

static int completed(void)
{
    return test.ring ? (int)(uk_a_load_acq_u32(&test.ring->state.head) - test.initial_head) - test.setup : 0;
}

static uint64_t now_ms(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
#endif
}

#include "file_paths.h"
#include "file_perf.h"

static void release_gate(void)
{
    if (uk_a_xchg_i32(&test.held, 0))
        CHECK(!test.gate(test.ctx, UK_FILE_RELEASE));
}

#include "file_mix.h"

/* A host call blocking the vCPU would also stop the resume loop's clock
 * checks. Never count progress after this emergency release. */
static THREAD_FN watchdog(void *unused)
{
    (void)unused;
    if (!wait_for(&test.finished, 60000)) {
        fprintf(stderr, "file FAIL watchdog mode=%s\n", test.mode);
        release_gate();
        abort();
    }
    return 0;
}

static void forward_replies(void);

static void trace_irq(void *cookie, uint32_t mask)
{
    CHECK(cookie == &test && !uk_a_load_i32(&test.detached));
    const uint32_t file = 1U << UK_IRQ_FILE, net = 1U << UK_IRQ_SOCK;
    uint32_t allowed = file | (test.groups & UK_SYSCALL_SOCKET ? net : 0);
    CHECK(mask && !(mask & ~allowed));
    if (mask & file) {
        if (path_mode())
            forward_replies();
        uk_a_inc_i32(&test.file_irqs);
    }
    if (mask & net)
        uk_a_inc_i32(&test.socket_irqs);
    test.env.raise_irq(test.env.cookie, mask);
}

static int32_t trace_attach(const uk_syscall_env_t *env, void **ctx)
{
    CHECK(uk_a_inc_i32(&test.attached) == 1);
    CHECK(env->groups == test.groups && env->raise_irq && env->cookie);
    test.env = *env;
    uk_syscall_env_t traced = *env;
    traced.raise_irq = trace_irq;
    traced.cookie = &test;
    CHECK(!test.host.attach(&traced, ctx) && *ctx);
    test.ctx = *ctx;
    CHECK(metric(UK_FILE_WORKER_LIMIT) == 128 && metric(UK_FILE_CAPACITY) > 128);
    if (is_mode("full") || is_mode("cancel")) {
        CHECK(!test.gate(*ctx, UK_FILE_TEST_PRESSURE));
        CHECK(metric(UK_FILE_CAPACITY) == 8 && metric(UK_FILE_WORKER_LIMIT) == 2);
    }
    CHECK(!metric(UK_FILE_STARTS) && !metric(UK_FILE_OUTSTANDING) && metric(UK_FILE_EXPORT_HANDLES) == 1);
    CHECK(!test.starts(*ctx, UK_HOST_SOCKET_OP_CREATE) && !test.starts(*ctx, UK_HOST_SOCKET_OP_ARM));
    if (test.stage && mixed()) {
        CHECK(!test.gate(*ctx, test.stage));
        uk_a_xchg_i32(&test.held, 1);
    }
    return 0;
}

static void trace_stop(void *ctx)
{
    CHECK(ctx == test.ctx && uk_a_inc_i32(&test.stopped) == 1);
    int stop = forced_stop(), none = is_mode("irq-fail") || socket_probe() || bench_net();
    int udp = test.stage || is_mode("both") || mixed() || socket_probe() || is_mode("no-read") || bench_net();
    if (benchmark())
        perf.peak = metric(UK_FILE_HANDLE_PEAK);
    int peak = metric(UK_FILE_STARTS);
    CHECK(none ? !peak : peak > 0 && peak <= metric(UK_FILE_WORKER_LIMIT));
    if (is_mode("full") || is_mode("cancel"))
        CHECK(peak == 2);
    CHECK(metric(UK_FILE_OUTSTANDING) == stop && metric(UK_FILE_GATED) == stop);
    CHECK(metric(UK_FILE_EXPORT_HANDLES) == 1);
    CHECK((metric(UK_FILE_FULL) > 0) == is_mode("full"));
    CHECK(metric(UK_FILE_CANCELED) == is_mode("cancel"));
    CHECK(test.starts(ctx, UK_HOST_SOCKET_OP_CREATE) == udp);
    CHECK(test.starts(ctx, UK_HOST_SOCKET_OP_ARM) == udp);
    test.consumed = completed();
    test.host.request_stop(ctx);
}

static void trace_detach(void *ctx)
{
    CHECK(ctx == test.ctx && uk_a_load_i32(&test.stopped) == 1);
    test.host.detach(ctx);
    CHECK(uk_a_inc_i32(&test.detached) == 1);
}

static int64_t trace_getcwd(void *ctx, uk_syscall_req_t *req)
{
    CHECK(ctx == test.ctx && req->group == UK_SYSCALL_FILE && req->op == UK_HOST_FILE_OP_GETCWD);
    CHECK(req->request_id && !req->input && !req->output);
    int64_t rc = test.host.file->getcwd(ctx, req);
    if (!rc)
        uk_a_inc_i32(&test.submitted);
    else
        CHECK(is_mode("full") && rc == -11);
    return rc;
}

static int64_t trace_ring(void *ctx, uk_syscall_req_t *req)
{
    CHECK(ctx == test.ctx && req->group == UK_SYSCALL_FILE && req->op == UK_HOST_FILE_OP_RING);
    if (!req->output) {
        CHECK(test.ring && !req->len && !path_mode());
        return test.host.file->ring(ctx, req);
    }
    CHECK(!test.ring && req->len == sizeof(*test.ring));
    CHECK((uintptr_t)req->output - (uintptr_t)test.base <= test.size - req->len);
    test.ring = req->output;
    test.initial_head = test.ring->state.head;
    if (!path_mode())
        return test.host.file->ring(ctx, req);
    test.shadow.state = test.ring->state;
    uk_syscall_req_t registration = *req;
    registration.output = &test.shadow;
    return test.host.file->ring(ctx, &registration);
}

/* Path probes alter selected records before the guest can consume them.
 * IRQ callbacks are serialized. Rearm before sampling tail so a later
 * publication will schedule another callback. These probes issue only a
 * handful of concurrent requests, well below the capacity of either ring. */
static void forward_replies(void)
{
    struct uk_file_ring *src = &test.shadow, *dst = test.ring;
    uk_a_or_u32(&src->state.armed, 1);
    uint32_t head = uk_a_load_acq_u32(&src->state.head);
    uint32_t tail = uk_a_load_acq_u32(&src->state.tail);
    CHECK(head == uk_a_load_acq_u32(&dst->state.tail));
    CHECK(tail - uk_a_load_acq_u32(&dst->state.head) <= UK_RING_CAPACITY);
    CHECK(!uk_a_load_acq_u32(&src->state.waiting));
    for (; head != tail; ++head) {
        unsigned i = head % UK_RING_CAPACITY;
        struct uk_file_record *record = &dst->entries[i];
        struct uk_file_completion c = src->entries[i].reply;
        CHECK(c.request_id && c.data_len <= UK_FILE_MAX_INLINE);
        record->reply = c;
        memcpy(record->data, src->entries[i].data, c.data_len);
        if (c.request_id == 1 && c.token && (c.flags & UK_FILE_AT_ROOT))
            continue; /* independent superblock reference */
        if (uk_a_cas_i64(&fixture.dir_id, (int64_t)c.request_id, 0) == (int64_t)c.request_id) {
            CHECK(!c.data_len && !c.token && !c.flags && !c.end_offset && c.result >= 0);
            identity_batch(&record->reply);
            directory_batch(fixture.dir_data, (size_t)record->reply.result);
        } else if (take_read(c.request_id)) {
            CHECK(!c.data_len && !c.token && !c.flags && !c.end_offset && c.result <= UK_FILE_MAX_IO);
        } else if (c.data_len && (!c.result || read_mode() || dir_mode() || write_mode() || attrs_mode() || move_mode())) {
            CHECK(!c.token);
            if (!c.result) {
                struct uk_file_stat st;
                CHECK(c.data_len == sizeof(st));
                void *data = record->data;
                memcpy(&st, data, sizeof(st));
                CHECK((st.mask & UK_FILE_STAT_BASIC) == UK_FILE_STAT_BASIC);
                CHECK(st.atime_nsec < 1000000000 && st.mtime_nsec < 1000000000 &&
                      st.ctime_nsec < 1000000000 && st.btime_nsec < 1000000000);
                if (is_mode("stat-only"))
                    stat_reply(c.request_id, data, st);
            } else {
                CHECK(c.result == c.data_len);
            }
        } else if (c.data_len) {
            CHECK(c.result == c.data_len);
            const char *path = (const char *)record->data;
            CHECK(memchr(path, 0, c.data_len) == path + c.data_len - 1);
        } else if (c.result > 0 && (write_mode() || move_mode())) {
            write_reply(&record->reply);
        } else {
            CHECK(path_mode() && c.result <= 0);
            if (c.token) {
                CHECK(!c.result);
                uk_a_inc_i32(&fixture.returned);
            }
        }
    }
    uk_a_store_rel_u32(&src->state.head, tail);
    uk_a_store_rel_u32(&dst->state.tail, tail);
    uk_a_and_u32(&dst->state.armed, 0);
}

static void check_held(void)
{
    CHECK(uk_a_load_i32(&test.held) && metric(UK_FILE_GATED) == test.blocked);
    CHECK(metric(UK_FILE_RUNNING) == test.blocked && !metric(UK_FILE_DONE));
    CHECK(metric(UK_FILE_EXPORT_HANDLES) == 1);
    CHECK(!completed());
}

/* Native mounts require the built-in attach, file and teardown callbacks
 * for token validation. Observe the same provider through a UDP socket
 * created by the emulated init before the first file submission. */
static int64_t proxy_create(void *ctx, uk_syscall_req_t *req)
{
    if (!test.ctx) {
        test.ctx = ctx;
        CHECK(!metric(UK_FILE_STARTS) && !metric(UK_FILE_OUTSTANDING));
        if (is_mode("full") || is_mode("cancel")) {
            CHECK(!test.gate(ctx, UK_FILE_TEST_PRESSURE));
            CHECK(metric(UK_FILE_CAPACITY) == 8 && metric(UK_FILE_WORKER_LIMIT) == 2);
        }
    }
    CHECK(ctx == test.ctx);
    return test.host.socket->create(ctx, req);
}

static int64_t trace_udp(void *ctx, uk_syscall_req_t *req)
{
    CHECK(ctx == test.ctx && req->group == UK_SYSCALL_SOCKET);
    CHECK(req->op == UK_HOST_SOCKET_OP_SEND || req->op == UK_HOST_SOCKET_OP_RECV);
    if (test.stage && !mixed() && !is_mode("ring"))
        check_held();
    int send = req->op == UK_HOST_SOCKET_OP_SEND;
    int64_t rc = (send ? test.host.socket->send : test.host.socket->recv)(ctx, req);
    if (is_mode("alloc") && (rc == -32 || rc == -107))
        CHECK(req->len == 32768);
    if (!send && rc == -11)
        uk_a_inc_i32(&test.would_block);
    if (rc > 0) {
        const void *data = send ? req->input : req->output;
        if (socket_fault() && rc == 8)
            CHECK(!memcmp(data, "kw-fault", 8));
        else
            CHECK(rc == 4 && !memcmp(data, "file", 4));
        uk_a_inc_i32(send ? &test.sent : &test.received);
    }
    return rc;
}

static void notify(void *unused)
{
    (void)unused;
    uk_a_inc_i32(&test.notices);
    signal_event(&test.wake);
}

static int64_t output(void *unused, uint64_t src, uint64_t len)
{
    (void)unused;
    CHECK(src >= 65536 && src <= test.size && len <= test.size - src);
    CHECK(len < sizeof(test.log) - test.used);
    memcpy(test.log + test.used, test.base + src, (size_t)len);
    test.used += (size_t)len;
    fwrite(test.base + src, 1, (size_t)len, stdout);
    fflush(stdout);
    return (int64_t)len;
}

static void panic_output(void *unused, uint64_t src, uint64_t len)
{
    output(unused, src, len);
}

static int64_t input(void *unused, uint64_t dst, uint64_t len)
{
    (void)unused;
    CHECK(dst >= test.rw && dst <= test.size && len <= test.size - dst);
    size_t n = strlen(test.reply);
    if (len < n)
        n = (size_t)len;
    memcpy(test.base + dst, test.reply, n);
    test.reply += n;
    return (int64_t)n;
}

/* A single withheld IRQ leaves the real producer and consumer indices
 * intact. Confirm both completed reads lose cancellation before waking
 * the guest, including the one waiting for space beyond the last slot. */
static int ring_barrier(void)
{
    static const char *markers[] = {"kwfile fillers", "kwfile last-slot", "kwfile backlog"};
    if (test.ack < 3) {
        if (!strstr(test.log, markers[test.ack]))
            return 0;
        int wanted = UK_RING_CAPACITY - 1 + test.ack;
        if (metric(UK_FILE_DONE) < wanted)
            return 1;
        CHECK(metric(UK_FILE_DONE) == wanted && metric(UK_FILE_OUTSTANDING) == wanted);
        CHECK(metric(UK_FILE_BACKLOG) == (test.ack == 2));
        test.ack++;
        test.reply = "ok\n";
    } else if (strstr(test.log, "kwfile progress")) {
        if (metric(UK_FILE_CANCEL_LATE) < 2)
            return 1;
        CHECK(metric(UK_FILE_CANCEL_LATE) == 2 && !metric(UK_FILE_CANCELED));
        CHECK(metric(UK_FILE_DONE) == UK_RING_CAPACITY + 1 && metric(UK_FILE_BACKLOG) == 1);
        CHECK(uk_a_load_i32(&test.sent) == 1 && uk_a_load_i32(&test.received) == 1);
        printf("file ring=%u backlog=%d late-cancel=%d\n", UK_RING_CAPACITY,
               metric(UK_FILE_BACKLOG), metric(UK_FILE_CANCEL_LATE));
        test.progress = 1;
        release_gate();
    }
    return 0;
}

/* A worker entering the test gate deliberately raises no IRQ. Only while
 * waiting to acknowledge a console barrier do we sample the gate state. */
static int advance(void)
{
    if (!test.ack && !uk_a_load_i32(&test.held) && strstr(test.log, "kwfile ready")) {
        if (test.proxy)
            CHECK(test.ctx && !metric(UK_FILE_OUTSTANDING));
        CHECK(!test.gate(test.ctx, test.stage));
        uk_a_xchg_i32(&test.held, 1);
        test.reply = "ok\n";
    }
    if (is_mode("ring"))
        return ring_barrier();
    if (!test.ack) {
        const char *marker = is_mode("full") ? "kwfile full" :
                             is_mode("cancel") ? "kwfile gate 2" : "kwfile gate 1";
        if (!strstr(test.log, marker))
            return 0;
        if (metric(UK_FILE_GATED) < test.blocked || (is_mode("full") && !metric(UK_FILE_FULL)))
            return 1;
        check_held();
        CHECK(metric(UK_FILE_OUTSTANDING) == (is_mode("full") ? 8 : test.blocked));
        CHECK(!uk_a_load_i32(&test.sent) && !uk_a_load_i32(&test.received));
        test.ack = 1;
        test.reply = "ok\n";
    } else if (is_mode("cancel") && test.ack == 1) {
        if (!strstr(test.log, "kwfile queued"))
            return 0;
        if (!metric(UK_FILE_QUEUED))
            return 1;
        check_held();
        CHECK(metric(UK_FILE_QUEUED) == 1 && metric(UK_FILE_OUTSTANDING) == 3);
        test.ack = 2;
        test.reply = "ok\n";
    } else if (strstr(test.log, "kwfile progress")) {
        check_held();
        CHECK(uk_a_load_i32(&test.sent) == 1 && uk_a_load_i32(&test.received) == 1);
        CHECK(metric(UK_FILE_OUTSTANDING) == (is_mode("full") ? 8 : test.blocked));
        if (is_mode("cancel"))
            CHECK(strstr(test.log, "kwfile interrupted") && metric(UK_FILE_CANCELED) == 1);
        test.progress = 1;
        if (!is_mode("stop"))
            release_gate();
    }
    return 0;
}

static int fault_barrier(void)
{
    const char *marker = test.ack ? "kwfile fault-progress" : "kwfile fault-pending";
    if (strstr(test.log, marker)) {
        /* No bytes of the faulting message may have reached the Host. */
        CHECK(uk_a_load_i32(&test.sent) == test.ack && uk_a_load_i32(&test.received) == test.ack);
        test.reply = "ok\n";
        test.progress = ++test.ack == 2;
    }
    return 0;
}

static void drive(uk_vm_t *vm, unsigned cpus, const char *probe)
{
    for (;;) {
        uk_exit_t e = uk_resume(vm);
        CHECK(!strstr(test.log, "kwfile FAIL"));
        if (e.kind == UK_EXIT_HALT) {
            char marker[64];
            snprintf(marker, sizeof(marker), "kwfile %s PASS", probe);
            CHECK(!forced_stop() && !e.exit_code && strstr(test.log, marker));
            CHECK(strstr(test.log, "canary OK"));
            CHECK(cpus == 1 || strstr(test.log, "Brought up 1 node, 2 CPUs"));
            CHECK(!is_mode("early") || strstr(test.log, "TEST file completion before wait"));
            if (is_mode("fallback")) {
                CHECK(strstr(test.log, "TEST file allocation rejected 131109"));
                CHECK(strstr(test.log, "TEST file allocation rejected 131072"));
                CHECK(strstr(test.log, "TEST file allocation rejected 65536"));
            }
            CHECK(!is_mode("irq-fail") || strstr(test.log, "TEST file IRQ installation rejected"));
            if (is_mode("alloc")) {
                const char *first = strstr(test.log, "TEST socket buffer allocation rejected");
                CHECK(first && strstr(first + 1, "TEST socket buffer allocation rejected"));
                CHECK(strstr(test.log, "TEST stream allocation rejected 131109"));
                CHECK(strstr(test.log, "TEST stream allocation rejected 131072"));
                CHECK(strstr(test.log, "TEST stream allocation rejected 65536"));
            }
            puts("halt=0");
            return;
        }
        CHECK(e.kind == UK_EXIT_IDLE || e.kind == UK_EXIT_YIELD);
        int sampling = !test.progress && (benchmark() ? perf_barrier() :
                       socket_fault() ? fault_barrier() : path_mode() ? path_barrier() :
                       with_fixture() ? mixed_barrier() : test.stage && advance());
        if (forced_stop() && test.progress) {
            uk_request_stop(vm);
            return;
        }
        if (*test.reply)
            uk_raise_irq_mask(vm, 1U << 1);
        else if (e.kind == UK_EXIT_IDLE) {
            int ms = sampling ? 1 : 60000;
            if (e.timeout_ns >= 0 && e.timeout_ns < ms * 1000000LL)
                ms = (int)((e.timeout_ns + 999999) / 1000000);
            wait_for(&test.wake, ms);
        }
    }
}

static void init_host(void)
{
    CHECK(!uk_host_syscalls_init_all(&test.host));
    test.gate = uk_host_file_gate;
    test.inspect = uk_host_file_inspect;
    test.starts = uk_host_socket_starts;
    test.contexts = uk_host_socket_contexts;
    CHECK(test.host.socket && test.host.file && test.host.file->stat && test.host.file->getcwd);
}

static uk_vm_t *create(const uk_config_t *cfg, const uk_syscall_table_t *table)
{
    char error[256] = {0};
    uk_vm_t *vm = uk_create_with_syscalls(cfg, table, error, sizeof(error));
    if (!vm)
        fprintf(stderr, "file mode=%s %s\n", test.mode, error);
    CHECK(vm);
    return vm;
}

static void verify_quiet(int notices, int file, int net)
{
    uint64_t end = now_ms() + 5000;
    while (test.contexts()) {
        CHECK(now_ms() < end);
        wait_for(&test.wake, 1);
    }
    CHECK(notices == uk_a_load_i32(&test.notices));
    CHECK(file == uk_a_load_i32(&test.file_irqs) && net == uk_a_load_i32(&test.socket_irqs));
}

static void verify_cleanup(uk_config_t cfg)
{
    int notices = uk_a_load_i32(&test.notices);
    int file = uk_a_load_i32(&test.file_irqs), net = uk_a_load_i32(&test.socket_irqs);
    if (test.proxy) {
        CHECK(test.progress && uk_a_load_i32(&test.sent) == 1 && uk_a_load_i32(&test.received) == 1);
        if (forced_stop()) {
            CHECK(test.contexts() == 1 && metric(UK_FILE_GATED) == 1);
            uk_host_ops_t empty = {0};
            cfg.ops = &empty;
            uk_destroy(create(&cfg, NULL));
            release_gate();
        }
        verify_quiet(notices, file, net);
        return;
    }
    CHECK(uk_a_load_i32(&test.stopped) == 1 && uk_a_load_i32(&test.detached) == 1);
    if (benchmark()) {
        CHECK((file > 0) == bench_file() && (net > 0) == bench_net());
        verify_quiet(notices, file, net);
        perf_report(cfg.nr_cpus);
        return;
    }
    int udp = socket_fault() ? 2 :
              test.stage || is_mode("both") || mixed() || is_mode("alloc") || is_mode("no-read");
    int jobs = is_mode("full") ? 9 : is_mode("cancel") ? 3 :
               is_mode("disabled") || is_mode("irq-fail") || socket_probe() ? 0 : 1;
    if (with_fixture())
        jobs = uk_a_load_i32(&test.submitted);
    int results = jobs - is_mode("cancel") - forced_stop();
    CHECK(uk_a_load_i32(&test.submitted) == jobs && test.consumed == results);
    CHECK((file > 0) == (results + test.setup > 0) && (net > 0) == (udp > 0));
    CHECK(uk_a_load_i32(&test.sent) == udp && uk_a_load_i32(&test.received) == udp);
    CHECK(test.progress == (with_fixture() || test.stage || socket_fault()));
    if (forced_stop()) {
        CHECK(test.contexts() == 1 && metric(UK_FILE_GATED) == 1 && metric(UK_FILE_STARTS) >= 1);
        uk_host_ops_t empty = {0};
        cfg.ops = &empty;
#ifdef UK_IOS
        if (mixed()) {
            uint64_t state[6] = {0};
            char error[256] = {0};
            uk_ios_snapshot(state);
            CHECK(state[0] == (uintptr_t)test.base && !state[1] && state[2] == 1);
            CHECK(!uk_create(&cfg, error, sizeof(error)) && strstr(error, "kernel mapping busy"));
            release_gate();
            verify_quiet(notices, file, net);
            uk_destroy(create(&cfg, NULL));
            puts("PASS delayed arena release and same-process restart");
            return;
        }
#endif
        uk_destroy(create(&cfg, NULL));
        CHECK(test.contexts() == 1 && metric(UK_FILE_GATED) == 1);
        release_gate();
    }
    verify_quiet(notices, file, net);
    printf("file jobs=%d completions=%d file-irqs=%d socket-irqs=%d contexts=0\n", jobs, results, file, net);
}

static int64_t open_export(void *ctx, uk_syscall_req_t *req)
{
    if (req->args.file.target[0].target_kind != UK_HOST_FILE_TARGET_EXPORT)
        return test.open ? test.open(ctx, req) : -95;
    CHECK(req->args.file.target[0].token == 1 && req->args.file.flags == UK_FILE_DIRECTORY);
    CHECK(!test.setup);
    ++test.setup;
    return test.host.file->open(ctx, req);
}

static int64_t setup_cwd(void *ctx, uk_syscall_req_t *req)
{
    CHECK(test.setup == 1);
    ++test.setup;
    return test.host.file->chdir(ctx, req);
}

void check_file(const char *image, const char *initrd, unsigned cpus, const char *mode)
{
    memset(&test, 0, sizeof(test));
    test.proxy = !strncmp(mode, "native-", 7);
    if (test.proxy)
        mode += 7;
    int primary = !strncmp(mode, "cpu0-", 5);
    test.mode = primary ? mode + 5 : mode;
    test.reply = "";
    test.groups = UK_SYSCALL_FILE;
    if (is_mode("no-read") ||
        (!is_mode("file") && !is_mode("disabled") && !path_mode() && !is_mode("inherit") && !bench_file()))
        test.groups |= UK_SYSCALL_SOCKET;
    if (is_mode("mix-iostop"))
        test.stage = UK_FILE_AFTER_SUBMISSION;
    else if (is_mode("mix-close"))
        test.stage = UK_FILE_BEFORE_CLOSE;
    else if (is_mode("mix-append") || is_mode("mix-stop"))
        test.stage = UK_FILE_AFTER_APPEND;
    else if (is_mode("ring"))
        test.stage = UK_FILE_HOLD_IRQ;
    else if (is_mode("delivery") || is_mode("stop"))
        test.stage = UK_FILE_BEFORE_DELIVERY;
    else if (is_mode("wait") || is_mode("cancel") || is_mode("full") ||
             (test.proxy && is_mode("fault")))
        test.stage = UK_FILE_BEFORE_IO;
    test.blocked = is_mode("cancel") || is_mode("full") ? 2 : 1;
    init_host();
    CHECK(!test.contexts());
    uk_socket_syscalls_t net = *test.host.socket;
    uk_file_syscalls_t file = *test.host.file;
    if (is_mode("file"))
        file = (uk_file_syscalls_t){
            .struct_size = sizeof(file),
            .close = test.host.file->close, .cancel = test.host.file->cancel
        };
    net.send = net.recv = trace_udp;
    if (!test.proxy) {
        file.getcwd = is_mode("disabled") ? NULL : trace_getcwd;
        file.ring = trace_ring;
    }
    if (benchmark()) {
        perf_setup(&net, &file);
    } else if (mixed() || is_mode("inherit") || is_mode("loader")) {
        fixture_create();
        file.open = file.create = file.close = file.read = file.write = trace_mixed;
        file.stat = file.getcwd = file.readdir = trace_mixed;
        if (is_mode("loader"))
            file.access = file.readlink = file.unlink = trace_mixed;
    } else if (path_mode()) {
        fixture_create();
        file.open = is_mode("no-open") ? NULL : trace_path;
        file.chdir = is_mode("no-chdir") ? NULL : trace_path;
        file.stat = file.access = file.close = trace_path;
        file.create = file.write = file.truncate = file.fsync = NULL;
        file.chmod = file.chown = NULL;
        file.mkdir = file.unlink = file.rename = file.symlink = NULL;
        file.link = file.statfs = file.utimens = NULL;
        if (move_mode()) {
            file.create = file.read = file.write = file.stat = file.chmod = trace_path;
            file.readlink = trace_path;
            file.symlink = is_mode("move") ? trace_path : NULL;
            file.mkdir = is_mode("no-mkdir") ? NULL : trace_path;
            file.unlink = is_mode("no-unlink") ? NULL : trace_path;
            file.rename = is_mode("no-rename") ? NULL : trace_path;
        } else if (attrs_mode()) {
            file.create = file.read = file.stat = file.readlink = trace_path;
            file.chmod = is_mode("no-chmod") ? NULL : trace_path;
            file.chown = is_mode("no-chown") ? NULL : trace_path;
        } else if (write_mode() || is_mode("no-open")) {
            file.create = is_mode("no-create") || is_mode("no-open") ? NULL : trace_path;
            file.write = is_mode("no-write") ? NULL : trace_path;
            file.truncate = is_mode("no-truncate") ? NULL : trace_path;
            file.read = file.stat = file.fsync = trace_path;
            if (io_size_mode())
                file.readdir = trace_path;
        } else if (is_mode("stat-only")) {
            file = (uk_file_syscalls_t){
                .struct_size = sizeof(file),
                .stat = trace_path, .close = trace_path, .ring = trace_ring, .cancel = test.host.file->cancel
            };
        } else if (dir_mode()) {
            file.readdir = is_mode("no-readdir") ? NULL : trace_path;
            file.stat = trace_path;
        } else if (read_mode()) {
            file.read = file.readlink = is_mode("no-read") ? NULL : trace_path;
            file.stat = is_mode("no-stat") ? NULL : trace_path;
        }
    }
    int directory = with_fixture() || bench_file();
    const char *root = directory ? fixture.dir : ".";
#ifdef UK_IOS
    char docs[4096];
    if (!directory) {
        fixture_path(docs, getenv("HOME"), "Documents");
        root = docs;
    }
#endif
    uk_file_export_t export_dir = {.id = 1, .host_path = root};
    if (test.proxy) {
        net.create = proxy_create;
        export_dir.read_only = UK_FILE_EXPORT_READ_ONLY | UK_FILE_EXPORT_NATIVE_EXEC;
    }
    file.export_count = 1;
    file.exports = &export_dir;
    uk_syscall_table_t table = test.host;
    if (!test.proxy) {
        test.open = file.open;
        file.open = open_export;
        if (!directory)
            file.chdir = setup_cwd;
        table.attach = trace_attach;
        table.request_stop = trace_stop;
        table.detach = trace_detach;
    }
    table.socket = test.groups & UK_SYSCALL_SOCKET ? &net : NULL;
    table.file = &file;
    uk_host_ops_t ops = {
        .notify = notify, .console_read = input, .console_write = output, .panic_write = panic_output
    };
    const char *probe = is_mode("delivery") ? (primary ? "cpu0-wait" : "wait") : mode;
    char cmdline[192];
    snprintf(cmdline, sizeof(cmdline), "console=hvc0 rdinit=/usr/bin/kwfile-test %s-- %s %u%s%s%s",
             is_mode("fallback") ? "kwfile.test_fallback=1 " :
             is_mode("early") ? "kwfile.test_early=1 " : is_mode("alloc") ? "kwsock.test_alloc=1 " : "",
             probe, cpus,
             directory ? " /kwfile-fixture" : "",
             attrs_mode() || move_mode() ? " " : "", attrs_mode() || move_mode() ? attrs_platform() : "");
    if (test.proxy)
        snprintf(cmdline, sizeof(cmdline), "console=hvc0 rdinit=/hold-init -- %s %u", probe, cpus);
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = cpus, .memory_bytes = 512ULL << 20,
        .kernel_path = image, .initrd_path = initrd, .cmdline = cmdline, .ops = &ops
    };
    init_event(&test.wake);
    init_event(&test.finished);
    uk_vm_t *vm = create(&cfg, &table);
    CHECK(uk_a_load_i32(&test.attached) == !test.proxy && test.contexts() == 1);
    memset(&table, 0, sizeof(table));
    memset(&net, 0, sizeof(net));
    memset(&file, 0, sizeof(file));
    test.base = uk_arena_retain(vm, &test.size, &test.rw);
    CHECK(test.base && test.rw < test.size);
    thread_t guard;
#ifdef _WIN32
    guard = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    CHECK(guard);
#else
    CHECK(!pthread_create(&guard, NULL, watchdog, NULL));
#endif
    drive(vm, cpus, probe);
    uk_destroy(vm);
    uk_arena_release(test.base);
    verify_cleanup(cfg);
    if (mixed() && forced_stop())
        mixed_output();
    if (with_fixture())
        fixture_remove();
    signal_event(&test.finished);
#ifdef _WIN32
    CHECK(WaitForSingleObject(guard, 5000) == WAIT_OBJECT_0 && CloseHandle(guard));
#else
    CHECK(!pthread_join(guard, NULL));
#endif
    finish(&test.finished);
    finish(&test.wake);
    /* Forced stop may interrupt the Guest console mid-line. */
    if (test.proxy && forced_stop())
        putchar('\n');
    printf("PASS %sfile cpus=%u mode=%s\n", test.proxy ? "native " : "", cpus, mode);
    fflush(stdout);
}

#ifndef UK_IOS
#ifdef __linux__
/* An executable root export must select Native-Only before checking the image or
 * trying to read the Hybrid initrd. Exercise both UP and SMP entry points. */
static void native_root(const char *image, unsigned cpus, const char *dir)
{
    uk_file_export_t roots[] = {
        {1, dir, UK_FILE_EXPORT_NATIVE_EXEC | UK_FILE_EXPORT_ROOTFS},
        {2, dir, UK_FILE_EXPORT_NATIVE_EXEC | UK_FILE_EXPORT_ROOTFS},
    };
    uk_syscall_table_t table = test.host;
    uk_file_syscalls_t file = *table.file;
    file.exports = roots;
    file.export_count = 2;
    table.file = &file;
    table.socket = NULL;
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = cpus, .memory_bytes = 512ULL << 20,
        .kernel_path = image, .initrd_path = "/missing-hybrid-initrd"
    };
    char error[512];
    CHECK(!uk_create_with_syscalls(&cfg, &table, error, sizeof(error)));
    CHECK(strstr(error, "invalid or duplicate file export"));
    file.export_count = 1;
    uk_destroy(create(&cfg, &table));
    CHECK(!cfg.flags);
    cfg.flags = UK_CFG_FLAG_NATIVE_ONLY;
    roots[0].read_only = UK_FILE_EXPORT_ROOTFS;
    CHECK(!uk_create_with_syscalls(&cfg, &table, error, sizeof(error)));
    CHECK(strstr(error, "invalid or duplicate file export"));
    roots[0].read_only |= UK_FILE_EXPORT_NATIVE_EXEC;
    const uint8_t spec[] = "mode=idle";
    cfg.boot_spec = spec;
    cfg.boot_spec_len = sizeof(spec) - 1;
    CHECK(!uk_create_with_syscalls(&cfg, &table, error, sizeof(error)));
    CHECK(strstr(error, "invalid boot specification"));
    cfg.boot_spec_len = 65537;
    CHECK(!uk_create_with_syscalls(&cfg, &table, error, sizeof(error)));
    CHECK(strstr(error, "invalid boot specification"));
    cfg.boot_spec_len = sizeof(spec);
    uk_destroy(create(&cfg, &table));
    printf("PASS native root cpus=%u\n", cpus);
}
#endif

int main(int argc, char **argv)
{
#ifdef __linux__
    if (argc == 5 && !strcmp(argv[4], "native-root")) {
        init_host();
        native_root(argv[1], 1, argv[3]);
        native_root(argv[2], 2, argv[3]);
        return 0;
    }
#endif
    if (argc < 5 || argc > 7 || (argc == 7 && strcmp(argv[6], "1") && strcmp(argv[6], "2"))) {
        fprintf(stderr, "usage: uk_file_test UP SMP INITRD IRQFAIL [mode [cpus]]\n");
        return 2;
    }
    const char *modes[] = {
        "bench-udp", "bench-tcp", "bench-read", "bench-write", "loader",
        "alloc", "fault", "cpu0-fault", "large", "fallback",
        "file", "disabled", "both", "wait", "delivery", "full", "cancel", "stop", "ring", "early", "irq-fail",
        "paths", "no-chdir", "no-open", "read", "stat-only", "no-read", "no-stat",
        "readdir", "no-readdir", "copy", "append", "write-errors", "no-write", "no-create", "no-truncate",
        "attrs", "no-chmod", "no-chown", "move", "no-mkdir", "no-unlink", "no-rename",
        "inherit", "mix-append", "mix-close", "mix-recv", "mix-stop", "cpu0-wait", "cpu0-delivery",
        "cpu0-mix-append", "cpu0-mix-close", "cpu0-mix-recv", "cpu0-mix-stop",
#ifdef _WIN32
        "mix-iostop", "cpu0-mix-iostop",
#endif
    };
    int ran = 0;
    /* These tests need the optional Linux module and a host-ABI ELF
     * in the working directory. Keep them out of the default matrix. */
    int proxy = argc >= 6 && !strncmp(argv[5], "native-", 7);
    for (unsigned cpus = 1; cpus <= 2; ++cpus) {
        if (argc == 7 && cpus != (unsigned)(argv[6][0] - '0'))
            continue;
        for (unsigned i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
            const char *mode = modes[i];
            if (!proxy && !strcmp(mode, "ring"))
                continue;
            /* The loader probe needs the extra distro files in dns.cpio. */
            if (argc < 6 && !strcmp(mode, "loader"))
                continue;
            if (argc >= 6 && strcmp(argv[5] + (proxy ? 7 : 0), mode))
                continue;
            if (proxy && strcmp(mode, "wait") && strcmp(mode, "delivery") &&
                strcmp(mode, "cpu0-wait") && strcmp(mode, "cpu0-delivery") &&
                strcmp(mode, "full") && strcmp(mode, "cancel") && strcmp(mode, "stop") &&
                strcmp(mode, "ring") && strcmp(mode, "fault"))
                continue;
            int special = !strcmp(mode, "early") || !strcmp(mode, "irq-fail") ||
                          !strcmp(mode, "alloc") || !strcmp(mode, "fallback");
            if (special && cpus > 1)
                continue;
            if (cpus == 1 && !strncmp(mode, "cpu0-", 5))
                continue;
            check_file(argv[special ? 4 : cpus], argv[3], cpus, proxy ? argv[5] : mode);
            ++ran;
        }
    }
    return ran ? 0 : 2;
}
#endif
