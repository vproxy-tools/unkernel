/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Exercise the public lifecycle with an instrumented registration. The
 * witness outlives the VM, including detach from a callback's own thread. */
#include "../internal.h"
#include "uk_host_syscall.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "stop FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); abort(); \
} } while (0)
#include "test_event.h"
#include "socket_ring.h"

enum scenario {
    NEVER, HALT, FATAL, STOP_RESUME, STOP_DESTROY, CPU0_DESTROY, CPU1_DESTROY,
    IRQ_STOP, IRQ_DESTROY, NOTIFY_DESTROY
};

static uk_syscall_table_t host;
static _Thread_local int in_socket_irq;
static struct {
    enum scenario mode;
    uk_vm_t *vm;
    uk_syscall_env_t env;
    void *host_ctx;
    struct uk_socket_ring *ring;
    uk_atomic_i32_t attached, stopped, stop_done, detached, terminal;
    uk_atomic_i32_t active, calls, notices, trigger, triggered;
    event_t entered, go, started, returned, done, wake, delivered;
    uint8_t *base;
    uint64_t size;
    size_t used;
    char log[131072];
} t;

static void socket_irq(void *cookie, uint32_t mask)
{
    CHECK(cookie == &t && mask == (1U << UK_IRQ_SOCK));
    CHECK(!uk_a_load_i32(&t.detached));
    in_socket_irq = 1;
    t.env.raise_irq(t.env.cookie, mask);
    in_socket_irq = 0;
    signal_event(&t.delivered);
}

static int32_t attach(const uk_syscall_env_t *env, void **ctx)
{
    CHECK(uk_a_inc_i32(&t.attached) == 1 && env->groups == UK_SYSCALL_SOCKET);
    t.env = *env;
    *ctx = &t;
    env->raise_irq(env->cookie, 1U << UK_IRQ_SOCK);
    CHECK(!uk_a_load_i32(&t.notices));
    if (t.mode == IRQ_STOP || t.mode == IRQ_DESTROY) {
        uk_syscall_env_t traced = *env;
        traced.cookie = &t;
        traced.raise_irq = socket_irq;
        CHECK(!host.attach(&traced, &t.host_ctx));
    }
    return 0;
}

static void stop(void *ctx)
{
    CHECK(ctx == &t && uk_a_inc_i32(&t.stopped) == 1 && !uk_a_load_i32(&t.detached));
    if (t.mode == STOP_RESUME || t.mode == STOP_DESTROY) {
        signal_event(&t.entered);
        CHECK(wait_for(&t.go, 10000));
    }
    if (t.host_ctx)
        host.request_stop(t.host_ctx);
    CHECK(!uk_a_load_i32(&t.detached));
    uk_a_xchg_i32(&t.stop_done, 1);
}

static void detach(void *ctx)
{
    CHECK(ctx == &t && uk_a_load_i32(&t.stop_done) && !uk_a_load_i32(&t.active));
    CHECK(uk_a_inc_i32(&t.detached) == 1);
    if (t.host_ctx)
        host.detach(t.host_ctx);
    signal_event(&t.done);
}

static int64_t operation(void *ctx, uk_syscall_req_t *req)
{
    if (req->op == UK_HOST_SOCKET_OP_RING) {
        CHECK(ctx == &t && !t.ring && req->output && req->len == sizeof(*t.ring));
        t.ring = req->output;
        return t.host_ctx ? host.socket->ring(t.host_ctx, req) : 0;
    }
    CHECK(ctx == &t && req->op == UK_HOST_SOCKET_OP_CREATE);
    CHECK(t.mode == CPU0_DESTROY || t.mode == CPU1_DESTROY);
    CHECK(uk_a_inc_i32(&t.calls) == 1);
    uk_a_inc_i32(&t.active);
    if (t.mode == CPU1_DESTROY) {
        signal_event(&t.entered);
        CHECK(wait_for(&t.go, 10000));
    }
    uk_destroy(t.vm);
    CHECK(!uk_a_load_i32(&t.detached));
    uk_a_dec_i32(&t.active);
    return -108;
}

static void notify(void *ctx)
{
    CHECK(ctx == &t && !uk_a_load_i32(&t.terminal));
    uk_a_inc_i32(&t.notices);
    if (in_socket_irq && t.mode == NOTIFY_DESTROY) {
        uk_a_inc_i32(&t.active);
        signal_event(&t.entered);
        CHECK(wait_for(&t.go, 10000));
        CHECK(!uk_a_load_i32(&t.detached));
        uk_a_dec_i32(&t.active);
    } else if (in_socket_irq && uk_a_load_i32(&t.trigger)) {
        CHECK(uk_a_inc_i32(&t.triggered) == 1);
        uk_a_inc_i32(&t.active);
        uk_request_stop(t.vm);
        uk_request_stop(t.vm);
        if (t.mode == IRQ_DESTROY)
            uk_destroy(t.vm);
        CHECK(!uk_a_load_i32(&t.detached));
        uk_a_dec_i32(&t.active);
    }
    signal_event(&t.wake);
}

static int64_t output(void *ctx, uint64_t src, uint64_t n)
{
    CHECK(ctx == &t && src <= t.size && n <= t.size - src && n < sizeof(t.log) - t.used);
    memcpy(t.log + t.used, t.base + src, (size_t)n);
    t.used += (size_t)n;
    return (int64_t)n;
}

static void begin(uk_config_t cfg, enum scenario mode)
{
    memset(&t, 0, sizeof(t));
    t.mode = mode;
    init_event(&t.entered);
    init_event(&t.go);
    init_event(&t.started);
    init_event(&t.returned);
    init_event(&t.done);
    init_event(&t.wake);
    init_event(&t.delivered);
    uk_host_ops_t ops = { .user_data = &t, .notify = notify, .console_write = output };
    uk_socket_syscalls_t net = {
        .struct_size = sizeof(net),
        .create = operation, .close = operation, .arm = operation, .ring = operation
    };
    uk_syscall_table_t table = {
        .struct_size = sizeof(table),
        .attach = attach, .request_stop = stop, .detach = detach, .socket = &net
    };
    cfg.ops = &ops;
    char err[256] = {0};
    t.vm = uk_create_with_syscalls(&cfg, &table, err, sizeof(err));
    if (!t.vm)
        fprintf(stderr, "stop: %s\n", err);
    CHECK(t.vm && uk_a_load_i32(&t.attached) == 1);
    t.base = uk_arena_retain(t.vm, &t.size, NULL);
    CHECK(t.base);
}

static void end(void)
{
    CHECK(wait_for(&t.done, 10000));
    CHECK(uk_a_load_i32(&t.stopped) == 1 && uk_a_load_i32(&t.detached) == 1);
    uk_a_xchg_i32(&t.terminal, 1);
    uk_arena_release(t.base);
    finish(&t.entered);
    finish(&t.go);
    finish(&t.started);
    finish(&t.returned);
    finish(&t.done);
    finish(&t.wake);
    finish(&t.delivered);
}

static THREAD_FN race_worker(void *first)
{
    if (first && t.mode == NOTIFY_DESTROY) {
        /* Direct runtime notifications do not carry a syscall dispatch
         * reference. Destroy must also wait for an active driver callback. */
        in_socket_irq = 1;
        uk_raise_irq_mask(t.vm, 1U << UK_IRQ_SOCK);
        in_socket_irq = 0;
    } else if (first) {
        uk_request_stop(t.vm);
    } else {
        signal_event(&t.started);
        if (t.mode != STOP_RESUME) {
            uk_destroy(t.vm);
        } else {
            uk_exit_t e = uk_resume(t.vm);
            CHECK(e.kind == UK_EXIT_HALT && !e.exit_code);
        }
        uk_a_xchg_i32(&t.terminal, 1);
        CHECK(uk_a_load_i32(&t.detached));
        signal_event(&t.returned);
    }
    return 0;
}

static thread_t launch(void *arg)
{
#ifdef _WIN32
    thread_t thread = CreateThread(NULL, 0, race_worker, arg, 0, NULL);
    CHECK(thread);
#else
    thread_t thread;
    CHECK(!pthread_create(&thread, NULL, race_worker, arg));
#endif
    return thread;
}

static void join(thread_t thread)
{
#ifdef _WIN32
    CHECK(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0);
    CHECK(CloseHandle(thread));
#else
    CHECK(!pthread_join(thread, NULL));
#endif
}

static void park(void)
{
    do {
        uk_exit_t e = uk_resume(t.vm);
        CHECK(e.kind == UK_EXIT_IDLE || e.kind == UK_EXIT_YIELD);
    } while (!uk_irq_word_offset(t.vm));
}

static void race(uk_config_t cfg, enum scenario mode)
{
    begin(cfg, mode);
    park();
    thread_t first = launch(&t);
    CHECK(wait_for(&t.entered, 10000));
    if (mode != NOTIFY_DESTROY) {
        uk_request_stop(t.vm);
        CHECK(uk_a_load_i32(&t.stopped) == 1);
        t.env.raise_irq(t.env.cookie, 1U << UK_IRQ_SOCK);
        CHECK(!(uk_atomic_load_u32(t.vm, uk_irq_word_offset(t.vm)) & (1U << UK_IRQ_SOCK)));
    }
    thread_t other = launch(NULL);
    CHECK(wait_for(&t.started, 10000));
    CHECK(!wait_for(&t.returned, 30) && !uk_a_load_i32(&t.detached));
    signal_event(&t.go);
    CHECK(wait_for(&t.returned, 10000));
    join(first);
    join(other);
    if (mode == STOP_RESUME)
        uk_destroy(t.vm);
    end();
}

static uk_syscall_req_t request(uint32_t op, uint64_t token)
{
    uk_syscall_req_t r = {
        .size = sizeof(r),
        .group = UK_SYSCALL_SOCKET, .op = op, .token = token
    };
    return r;
}

/* Use the runtime's registered cookie and the real event thread. Drive
 * the Host control slots directly while CPU 0 is parked, then send from
 * an independent peer so no host operation races its own destruction. */
static void interrupt(uk_config_t cfg, enum scenario mode)
{
    begin(cfg, mode);
    park();
    const uk_socket_syscalls_t *net = host.socket;
    uk_syscall_req_t r = request(UK_HOST_SOCKET_OP_CREATE, 0);
    r.args.socket.type = r.args.socket.addr.family = 2;
    struct uk_socket_ring local = {.state.armed = 1};
    if (!t.ring) {
        uk_syscall_req_t init = request(UK_HOST_SOCKET_OP_RING, 0);
        init.output = &local;
        init.len = sizeof(local);
        CHECK(!operation(&t, &init));
    }
    CHECK(net->create(t.host_ctx, &r) == -115 && wait_for(&t.delivered, 10000));
    expect_init(t.ring);
    CHECK(!net->create(t.host_ctx, &r));
    uint64_t token = r.result.socket.token;
    r = request(UK_HOST_SOCKET_OP_BIND, token);
    r.args.socket.addr.family = 2;
    r.args.socket.addr.address[0] = 127;
    r.args.socket.addr.address[3] = 1;
    CHECK(!net->bind(t.host_ctx, &r));
    r = request(UK_HOST_SOCKET_OP_GETNAME, token);
    CHECK(!net->getname(t.host_ctx, &r) && r.result.socket.addr.port);
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = r.result.socket.addr.port };
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#ifdef __APPLE__
    dst.sin_len = sizeof(dst);
#endif
    r = request(UK_HOST_SOCKET_OP_ARM, token);
    r.args.socket.flags = UK_SOCKET_IN;
    CHECK(net->arm(t.host_ctx, &r) == -115 && wait_for(&t.delivered, 10000));
    expect_init(t.ring);
    CHECK(!net->arm(t.host_ctx, &r));
    uk_a_xchg_i32(&t.trigger, 1);
#ifdef _WIN32
    WSADATA wsa;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &wsa));
    SOCKET peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(peer != INVALID_SOCKET);
#else
    int peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(peer >= 0);
#endif
    CHECK(sendto(peer, "x", 1, 0, (struct sockaddr *)&dst, sizeof(dst)) == 1);
    CHECK(wait_for(&t.delivered, 10000) && uk_a_load_i32(&t.triggered) == 1);
    if (mode == IRQ_STOP) {
        CHECK(uk_resume(t.vm).kind == UK_EXIT_HALT);
        CHECK(uk_a_load_i32(&t.detached));
        uk_a_xchg_i32(&t.terminal, 1);
        uk_destroy(t.vm);
    }
    CHECK(uk_a_load_i32(&t.detached));
    uk_a_xchg_i32(&t.terminal, 1);
    CHECK(!wait_for(&t.delivered, 30));
#ifdef _WIN32
    CHECK(!closesocket(peer) && !WSACleanup());
#else
    CHECK(!close(peer));
#endif
    end();
}

static void boot(uk_config_t cfg, enum scenario mode)
{
    cfg.cmdline = mode == HALT ? "console=hvc0 rdinit=/usr/bin/kwsock-test -- guest" :
                  "console=hvc0 maxcpus=1 rdinit=/usr/bin/kwsock-test -- objects";
    begin(cfg, mode);
    for (;;) {
        uk_exit_t e = uk_resume(t.vm);
        if (e.kind == UK_EXIT_HALT) {
            CHECK(!e.exit_code && uk_a_load_i32(&t.detached));
            break;
        }
        CHECK(e.kind == UK_EXIT_IDLE || e.kind == UK_EXIT_YIELD);
        if (e.kind == UK_EXIT_IDLE)
            wait_for(&t.wake, e.timeout_ns < 0 ? -1 : (int)((e.timeout_ns + 999999) / 1000000));
    }
    uk_a_xchg_i32(&t.terminal, 1);
    if (mode == HALT) {
        CHECK(strstr(t.log, "canary OK") && strstr(t.log, "kwsock guest PASS"));
        CHECK(cfg.nr_cpus == 1 || strstr(t.log, "Brought up 1 node, 2 CPUs"));
        puts("halt=0 canary OK");
        uk_request_stop(t.vm);
        uk_request_stop(t.vm);
        CHECK(uk_resume(t.vm).kind == UK_EXIT_HALT);
        CHECK(!wait_for(&t.delivered, 30));
        uk_destroy(t.vm);
    } else {
        CHECK(uk_a_load_i32(&t.calls) == 1);
    }
    end();
}

static void init_host(void)
{
    CHECK(!uk_host_syscalls_init_all(&host));
    host.file = NULL;
}

static void suite(uk_config_t cfg, uk_config_t linux_cfg)
{
    begin(cfg, NEVER);
    uk_destroy(t.vm);
    end();
    race(cfg, STOP_RESUME);
    race(cfg, STOP_DESTROY);
    race(cfg, NOTIFY_DESTROY);
    interrupt(cfg, IRQ_STOP);
    interrupt(cfg, IRQ_DESTROY);
    boot(linux_cfg, CPU0_DESTROY);
    boot(linux_cfg, HALT);
    printf("PASS stop cpus=%u\n", cfg.nr_cpus);
}

#ifdef UK_IOS
void check_stop(const char *kernel, const char *initrd, uint32_t cpus)
{
    init_host();
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = cpus, .memory_bytes = 512ULL << 20,
        .kernel_path = kernel, .initrd_path = initrd, .cmdline = "console=hvc0 rdinit=/init"
    };
    suite(cfg, cfg);
}
#else
int main(int argc, char **argv)
{
    CHECK(argc == 5);
    init_host();
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = 1, .memory_bytes = 64ULL << 20,
        .kernel_path = argv[1], .cmdline = "error"
    };
    begin(cfg, FATAL);
    uk_exit_t e = uk_resume(t.vm);
    CHECK(e.kind == UK_EXIT_ERROR && e.exit_code == -38 && uk_a_load_i32(&t.detached));
    uk_a_xchg_i32(&t.terminal, 1);
    uk_request_stop(t.vm);
    uk_destroy(t.vm);
    end();
    for (cfg.nr_cpus = 1; cfg.nr_cpus <= 2; ++cfg.nr_cpus) {
        cfg.cmdline = "park";
        uk_config_t linux_cfg = cfg;
        linux_cfg.kernel_path = argv[1 + cfg.nr_cpus];
        linux_cfg.initrd_path = argv[4];
        linux_cfg.memory_bytes = 512ULL << 20;
        suite(cfg, linux_cfg);
    }
    cfg.cmdline = "stop";
    cfg.nr_cpus = 2;
    begin(cfg, CPU1_DESTROY);
    CHECK(uk_resume(t.vm).kind == UK_EXIT_IDLE && wait_for(&t.entered, 10000));
    signal_event(&t.go);
    end();
    puts("PASS stop from secondary while CPU 0 idle");
    return 0;
}
#endif
