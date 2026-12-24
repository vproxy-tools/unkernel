/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* The desktop and iOS harnesses run one probe VM at a time. */
#pragma once
#include "../internal.h"
#include "uk_syscall.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SOCK_CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "kwsock FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); abort(); \
} } while (0)
#include "udp_peer.h"

static struct {
    uk_syscall_table_t host;
    uk_socket_syscalls_t net;
    int32_t (*inspect)(void *, uint64_t);
    int32_t (*monitor)(void *);
    int32_t (*starts)(void *, uint32_t);
    int32_t (*fail_start)(void *, int32_t);
    uk_syscall_env_t env;
    struct uk_socket_ring source, *guest;
    uk_mutex_t publish;
    const uk_host_ops_t *driver;
    void *ctx;
    const char *probe;
    int disabled, udp, denied, control, stopped, detached;
    int events, arm_fail, irq_fail, monitor_state, live, quiet_irqs;
    int blocking, epoll, connect, tcp, close_probe, early_close;
    int serving, listen_denied, accept_denied, datagram;
    int options, io, netns, exec_probe, smp, order, ipv6, dns, interfaces;
    char http_port[16];
    unsigned stage;
    uk_atomic_i32_t creates, creates6, closes, policy_denials;
    uk_atomic_i32_t arms, init, irqs, readable, pending, done;
    uk_atomic_i32_t restarts[2], readers[2];
} sockets;
static void kwsock_forward(void);

/* Serialize test injections with the real producer. Both the order and
 * close probes use the guest's release of head as the delivery barrier. */
static int kwsock_consumed(uint32_t after)
{
    return uk_a_load_acq_u32(&sockets.guest->state.head) - after < UK_RING_CAPACITY;
}

static void kwsock_publish(uint32_t tail)
{
    struct uk_ring_state *s = &sockets.guest->state;
    uk_a_store_rel_u32(&s->tail, tail);
    if (uk_a_and_u32(&s->armed, 0))
        sockets.env.raise_irq(sockets.env.cookie, 1U << UK_IRQ_SOCK);
}

#include "tcp_peer.h"
#include "server_peer.h"
#include "datagram_peer.h"
#include "close_peer.h"
#include "order_peer.h"
#include "dns_peer.h"

/* Only the resolver test can remap port 53, and only on loopback. The
 * guest libc has no way to specify a nonprivileged port in resolv.conf. */
static int64_t dns_call(void *ctx, uk_syscall_req_t *req)
{
    const uk_socket_syscalls_t *net = sockets.host.socket;
    static const uint8_t local[] = {127, 0, 0, 1};
    struct uk_socket_address *a = &req->args.socket.addr;
    uint16_t port = a->port;
    if (a->family == 2 && port == htons(53) && !memcmp(a->address, local, sizeof(local)))
        a->port = htons((uint16_t)dns_port());
    uk_syscall_fn fn = req->op == UK_HOST_SOCKET_OP_CONNECT ? net->connect :
                       req->op == UK_HOST_SOCKET_OP_SEND ? net->send :
                       req->op == UK_HOST_SOCKET_OP_RECV ? net->recv : net->getname;
    int64_t rc = fn(ctx, req);
    a->port = port;
    a = &req->result.socket.addr;
    if (a->family == 2 && ntohs(a->port) == dns_port() && !memcmp(a->address, local, sizeof(local)))
        a->port = htons(53);
    return rc;
}

static void kwsock_irq(void *cookie, uint32_t mask)
{
    SOCK_CHECK(cookie == &sockets && mask == (1U << UK_IRQ_SOCK));
    uk_a_inc_i32(&sockets.irqs);
    kwsock_forward();
}

static int32_t kwsock_attach(const uk_syscall_env_t *env, void **ctx)
{
    SOCK_CHECK(!sockets.ctx && env->groups == UK_SYSCALL_SOCKET);
    sockets.env = *env;
    uk_syscall_env_t traced = *env;
    traced.cookie = &sockets;
    traced.raise_irq = kwsock_irq;
    int32_t rc = sockets.host.attach(&traced, ctx);
    if (!rc) {
        sockets.ctx = *ctx;
        uk_mutex_init(&sockets.publish);
        SOCK_CHECK(!sockets.inspect(*ctx, 0) && !sockets.monitor(*ctx));
        if (sockets.arm_fail)
            SOCK_CHECK(!sockets.fail_start(*ctx, -12));
    }
    return rc;
}

static void kwsock_stop(void *ctx)
{
    SOCK_CHECK(ctx == sockets.ctx && !sockets.stopped);
    sockets.monitor_state = sockets.monitor(ctx);
    if (sockets.smp) {
        SOCK_CHECK(sockets.starts(ctx, UK_HOST_SOCKET_OP_CREATE) == 1);
        SOCK_CHECK(sockets.starts(ctx, UK_HOST_SOCKET_OP_ARM) == 1);
    }
    sockets.live = sockets.inspect(ctx, 0);
    sockets.host.request_stop(ctx);
    sockets.stopped = 1;
}

static void kwsock_detach(void *ctx)
{
    SOCK_CHECK(ctx == sockets.ctx && sockets.stopped && !sockets.detached);
    sockets.host.detach(ctx);
    uk_mutex_destroy(&sockets.publish);
    sockets.detached = 1;
}

#ifndef __linux__
/* Check the same host callbacks on iOS and both non-Linux desktops,
 * before binding the UDP sockets used for actual traffic. */
static void kwsock_udp_options(void *ctx, uint64_t token)
{
    const uint32_t names[] = {2, 9, 13}; /* Linux REUSEADDR, KEEPALIVE, LINGER */
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        int32_t data[2] = {1, 0};
        uk_syscall_req_t opt = {
            .size = sizeof(opt),
            .group = UK_SYSCALL_SOCKET, .token = token, .op = UK_HOST_SOCKET_OP_SETOPT,
            .args.socket = {.protocol = 1, .option = names[i]},
            .input = data, .len = names[i] == 13 ? sizeof(data) : sizeof(data[0])
        };
        int expected = names[i] == 2 ? -92 : 0;
        SOCK_CHECK(sockets.host.socket->setopt(ctx, &opt) == expected);
        opt.op = UK_HOST_SOCKET_OP_GETOPT;
        opt.input = NULL;
        opt.output = data;
        memset(data, 0xff, sizeof(data));
        SOCK_CHECK(sockets.host.socket->getopt(ctx, &opt) == expected);
        if (!expected) {
            SOCK_CHECK(opt.result.socket.copied == opt.len);
            SOCK_CHECK(!data[0] && (names[i] != 13 || !data[1]));
        }
    }
}
#endif

/* A test-only policy for the single creator in objects and isolation A.
 * Keep this in sync with the batch size in guest/src/test/kwsock.c. */
enum { SOCKET_POLICY_LIMIT = 96 };

static int64_t policy_create(void *ctx, uk_syscall_req_t *req, uk_syscall_fn create,
                             uk_atomic_i32_t *denials)
{
    if (sockets.inspect(ctx, 0) < SOCKET_POLICY_LIMIT)
        return create(ctx, req);
    req->result.socket = (struct uk_socket_result){0};
    uk_a_inc_i32(denials);
    return -24; /* Linux EMFILE */
}

static int64_t kwsock_create(void *ctx, uk_syscall_req_t *req)
{
    const struct uk_socket_args *a = &req->args.socket;
    SOCK_CHECK(!a->flags);
    SOCK_CHECK(a->addr.family == 2 || ((sockets.ipv6 || sockets.dns || sockets.interfaces) &&
                                      a->addr.family == 10));
    SOCK_CHECK((a->type == 1 && a->protocol == 6) || (a->type == 2 && a->protocol == 17));
    uk_syscall_fn create = sockets.host.socket->create;
    int64_t rc = !strcmp(sockets.probe, "objects")
        ? policy_create(ctx, req, create, &sockets.policy_denials) : create(ctx, req);
    if (!rc) {
        uint64_t token = req->result.socket.token;
        SOCK_CHECK(token && token != UINT64_MAX && sockets.inspect(ctx, token) > 0);
#ifndef __linux__
        if (a->type == 2 && (sockets.datagram || sockets.ipv6))
            kwsock_udp_options(ctx, token);
#endif
        int i = uk_a_inc_i32(&sockets.creates) - 1;
        if (a->addr.family == 10)
            uk_a_inc_i32(&sockets.creates6);
        if (sockets.close_probe)
            close_created(i, token);
    } else if (rc == -115 || rc == -24) {
        SOCK_CHECK(!req->result.socket.token);
    }
    return rc;
}

static int64_t kwsock_close(void *ctx, uk_syscall_req_t *req)
{
    SOCK_CHECK(req->token && sockets.inspect(ctx, req->token) > 0);
    int i = uk_a_inc_i32(&sockets.closes) - 1;
    if (sockets.close_probe)
        SOCK_CHECK(req->token == close_token(i));
    int64_t rc = sockets.host.socket->close(ctx, req);
    SOCK_CHECK((!rc || rc == UK_SOCKET_CLOSE_PENDING) && sockets.inspect(ctx, req->token) == -9);
    if (rc == UK_SOCKET_CLOSE_PENDING)
        uk_a_inc_i32(&sockets.pending);
    if (sockets.close_probe && !rc && close_finished(req->token)) {
        if (sockets.early_close)
            close_inject(i, UK_HOST_SOCKET_EVENT_CLOSE_DONE);
        return UK_SOCKET_CLOSE_PENDING;
    }
    return rc;
}

static int64_t kwsock_arm(void *ctx, uk_syscall_req_t *req)
{
    SOCK_CHECK(req->token && sockets.inspect(ctx, req->token) > 0);
    if (sockets.early_close) {
        /* Leave this real socket unmonitored for a synchronous backend
         * close on every OS, then queue its completion before returning. */
        req->result.socket = (struct uk_socket_result){.seq = 1, .mask = UK_SOCKET_OUT};
        return 0;
    }
    int64_t rc = sockets.host.socket->arm(ctx, req);
    if (!rc) {
        SOCK_CHECK(req->result.socket.seq && sockets.monitor(ctx) == 1);
        uk_a_inc_i32(&sockets.arms);
    }
    return rc;
}

static int kwsock_observe(const struct uk_host_socket_event *e, uint32_t after)
{
    if (e->kind == UK_HOST_SOCKET_EVENT_READY) {
        SOCK_CHECK(e->seq && e->token);
        if (e->edges & UK_SOCKET_IN) {
            uk_a_inc_i32(&sockets.readable);
            if (sockets.order)
                order_ready(e, after);
        }
    } else if (e->kind == UK_HOST_SOCKET_EVENT_CLOSE_DONE) {
        SOCK_CHECK(e->token && sockets.inspect(sockets.ctx, e->token) == -9);
        uk_a_inc_i32(&sockets.done);
        if (sockets.close_probe && close_finished(e->token))
            return 0;
    } else {
        SOCK_CHECK(e->kind == UK_HOST_SOCKET_EVENT_INIT);
        uk_a_inc_i32(&sockets.init);
    }
    return 1;
}

/* A private ring lets the peer hold real completions and suppress selected
 * CLOSE_DONEs before publishing them into the guest's ring. */
static void kwsock_forward(void)
{
    uk_mutex_lock(&sockets.publish);
    if (uk_a_load_i32(&tcp.hold)) {
        uk_a_inc_i32(&tcp.deferred);
        uk_mutex_unlock(&sockets.publish);
        sockets.driver->notify(sockets.driver->user_data);
        return;
    }
    struct uk_ring_state *src = &sockets.source.state, *dst = &sockets.guest->state;
    uint32_t head = uk_a_load_acq_u32(&src->head);
    uint32_t tail = uk_a_load_acq_u32(&dst->tail);
    uint32_t before = head, start = tail;
    uk_a_and_u32(&dst->waiting, 0);
    for (;;) {
        uint32_t end = uk_a_load_acq_u32(&src->tail);
        SOCK_CHECK(end - head <= UK_RING_CAPACITY);
        if (head == end) {
            uk_a_or_u32(&src->armed, 1);
            if (uk_a_load_acq_u32(&src->tail) == end)
                break;
            continue;
        }
        if (tail - uk_a_load_acq_u32(&dst->head) == UK_RING_CAPACITY) {
            uk_a_or_u32(&dst->waiting, 1);
            if (tail - uk_a_load_acq_u32(&dst->head) == UK_RING_CAPACITY)
                break;
            uk_a_and_u32(&dst->waiting, 0);
        }
        const struct uk_host_socket_event *e = &sockets.source.entries[head++ % UK_RING_CAPACITY];
        if (kwsock_observe(e, tail + 1))
            sockets.guest->entries[tail++ % UK_RING_CAPACITY] = *e;
    }
    if (tail != start)
        kwsock_publish(tail);
    uk_a_store_rel_u32(&src->head, head);
    int kick = head != before && uk_a_and_u32(&src->waiting, 0);
    uk_mutex_unlock(&sockets.publish);
    if (kick) {
        uk_syscall_req_t req = {.size = sizeof(req), .group = UK_SYSCALL_SOCKET,
                                .op = UK_HOST_SOCKET_OP_RING};
        SOCK_CHECK(!sockets.host.socket->ring(sockets.ctx, &req));
    }
}

static int64_t kwsock_ring(void *ctx, uk_syscall_req_t *req)
{
    SOCK_CHECK(ctx == sockets.ctx && req->op == UK_HOST_SOCKET_OP_RING);
    if (!req->output) {
        SOCK_CHECK(sockets.guest && !req->len);
        kwsock_forward();
        return 0;
    }
    SOCK_CHECK(!sockets.guest && req->len == sizeof(sockets.source));
    sockets.guest = req->output;
    sockets.source.state.armed = 1;
    uk_syscall_req_t bind = *req;
    bind.output = &sockets.source;
    return sockets.host.socket->ring(ctx, &bind);
}

/* Distinct receive capacities identify each task on the shared socket.
 * CPU 0 may already be idle when CPU 1 reaches the barrier. Latch a
 * wakeup for the test driver only, without injecting an IRQ in Linux. */
static int64_t kwsock_recv(void *ctx, uk_syscall_req_t *req)
{
    int64_t rc = sockets.host.socket->recv(ctx, req);
    if (rc == -11) {
        int reached = 0;
        if (req->len == 100 || req->len == 101)
            reached = uk_a_inc_i32(&sockets.restarts[req->len - 100]) == 2;
        if (req->len == 64 || req->len == 65)
            reached = uk_a_inc_i32(&sockets.readers[req->len - 64]) == 1;
        if (reached)
            sockets.driver->notify(sockets.driver->user_data);
    }
    return rc;
}

static int64_t kwsock_setopt(void *ctx, uk_syscall_req_t *req)
{
    const struct uk_socket_args *a = &req->args.socket;
    SOCK_CHECK(!a->value && !a->flags && !req->output);
    if (a->protocol == 1 && a->option == 2 && req->len >= sizeof(int32_t)) {
        int32_t value;
        memcpy(&value, req->input, sizeof(value));
        if (!value)
            return -13; /* policy denies disabling SO_REUSEADDR */
    }
    return sockets.host.socket->setopt(ctx, req);
}

static void kwsock_register(uk_syscall_table_t *table, const uk_socket_syscalls_t *net,
                            int32_t (*inspect)(void *, uint64_t), int32_t (*monitor)(void *),
                            int32_t (*fail_start)(void *, int32_t), int32_t (*count)(void *, uint64_t),
                            int32_t (*starts)(void *, uint32_t), const uk_host_ops_t *driver,
                            const char *probe)
{
    memset(&sockets, 0, sizeof(sockets));
    memset(&tcp, 0, sizeof(tcp));
    memset(&server, 0, sizeof(server));
    memset(&closing, 0, sizeof(closing));
    memset(&order_peer, 0, sizeof(order_peer));
    SOCK_CHECK(inspect && monitor && fail_start && count && starts);
    sockets.starts = starts;
    tcp.count = count;
    sockets.inspect = inspect;
    sockets.monitor = monitor;
    sockets.fail_start = fail_start;
    sockets.driver = driver;
    sockets.probe = probe;
    sockets.disabled = !strcmp(probe, "disabled");
    sockets.udp = !strncmp(probe, "udp", 3);
    sockets.datagram = !strcmp(probe, "datagram") || !strcmp(probe, "datagram-data");
    sockets.options = !strcmp(probe, "options");
    sockets.io = !strcmp(probe, "io");
    sockets.netns = !strcmp(probe, "netns");
    sockets.exec_probe = !strcmp(probe, "exec");
    sockets.smp = !strcmp(probe, "smp");
    sockets.order = !strcmp(probe, "order");
    sockets.ipv6 = !strcmp(probe, "ipv6");
    sockets.interfaces = !strcmp(probe, "interfaces");
    sockets.dns = !strcmp(probe, "dns");
    sockets.denied = !strcmp(probe, "udp-denied");
    sockets.control = !strcmp(probe, "udp-control");
    sockets.events = !strcmp(probe, "events");
    sockets.blocking = !strcmp(probe, "blocking");
    sockets.epoll = !strcmp(probe, "epoll");
    sockets.tcp = !strcmp(probe, "tcp");
    sockets.serving = !strcmp(probe, "server");
    sockets.listen_denied = !strcmp(probe, "listen-denied");
    sockets.accept_denied = !strcmp(probe, "accept-denied");
    sockets.connect = !strcmp(probe, "connect");
    sockets.early_close = !strcmp(probe, "early-close");
    sockets.close_probe = sockets.early_close || !strcmp(probe, "close");
    sockets.arm_fail = !strcmp(probe, "arm-fail");
    sockets.irq_fail = !strcmp(probe, "irq-fail");
    sockets.host = *table;
    sockets.host.socket = net;
    sockets.net = *net;
    sockets.net.create = sockets.disabled ? NULL : kwsock_create;
    sockets.net.close = kwsock_close;
    sockets.net.arm = kwsock_arm;
    sockets.net.ring = kwsock_ring;
    if (sockets.dns) {
        dns_start(INADDR_LOOPBACK);
        snprintf(sockets.http_port, sizeof(sockets.http_port), "%u\n", http_port());
        sockets.net.connect = sockets.net.send = sockets.net.recv = sockets.net.getname = dns_call;
    }
    if (sockets.order)
        sockets.net.send = order_send;
    if (sockets.serving || sockets.options || sockets.io || sockets.netns || sockets.ipv6)
        sockets.net.accept = server_accept;
    if (sockets.options)
        sockets.net.setopt = kwsock_setopt;
    if (sockets.listen_denied)
        sockets.net.listen = NULL;
    if (sockets.accept_denied)
        sockets.net.accept = NULL;
    if (sockets.blocking)
        sockets.net.recv = kwsock_recv;
    if (sockets.tcp || sockets.connect)
        sockets.net.connect = tcp_connect_call;
    if (sockets.tcp)
        sockets.net.recv = sockets.net.send = tcp_data_call;
    if (sockets.denied)
        sockets.net.send = sockets.net.recv = NULL;
    if (sockets.control) {
        sockets.net.bind = sockets.net.getname = sockets.net.readable_bytes = NULL;
        sockets.net.getopt = sockets.net.setopt = NULL;
    }
    table->socket = &sockets.net;
    table->attach = kwsock_attach;
    table->request_stop = kwsock_stop;
    table->detach = kwsock_detach;
}

/* The guest won't run the next socket operation until it reads "ok\n".
 * The guest's RLIMIT failure must include two successful host allocations
 * and two closes, independently of the errno observed in user space. */
static const struct {
    const char *marker;
    int live, creates;
} phases[] = {
    {"kwsock open ", 2, 2}, {"kwsock dup ", 1, 2}, {"kwsock fork ", 1, 2},
    {"kwsock rollback ", 0, 4}, {"kwsock growth ", SOCKET_POLICY_LIMIT, 4 + SOCKET_POLICY_LIMIT},
    {"kwsock closed ", 0, 5 + SOCKET_POLICY_LIMIT}
};

static const char *wait_probe(const char *log, int idle)
{
    if (!sockets.stage) {
        const char *marker = sockets.blocking ? "kwsock blocking " : "kwsock epoll ";
        const char *p = strstr(log, marker);
        if (!p || !strchr(p, '\n'))
            return NULL;
        udp_prepare(strtol(p + strlen(marker), NULL, 10));
        if (sockets.epoll)
            udp_send_packet(sizeof(udp_peer.data));
        sockets.stage = 1;
        return "ok\n";
    }
    if (sockets.epoll) {
        if (sockets.stage == 3 && strstr(log, "kwsock oneshot 1")) {
            udp_send_packet(17);
            sockets.stage++;
            return "ok\n";
        }
        if (idle && ((sockets.stage == 1 && strstr(log, "kwsock edge 0")) ||
                     (sockets.stage == 2 && strstr(log, "kwsock edge 1")))) {
            udp_send_packet(31);
            sockets.stage++;
        }
        return NULL;
    }
    if (sockets.stage < 4 && strstr(log, "kwsock readers 2")) {
        sockets.stage = 4;
        return "ok\n";
    }
    /* No console IRQ while the receivers wait. A restarted receive and
     * progress by the pinned sibling must both precede the first send. */
    if (idle && sockets.stage <= 2) {
        unsigned cpu = sockets.stage - 1;
        if (strstr(log, cpu ? "kwsock progress 1" : "kwsock progress 0") &&
            uk_a_load_i32(&sockets.restarts[cpu]) >= 2) {
            udp_send_packet(17);
            sockets.stage++;
        }
    }
    if (idle && sockets.stage == 4 && uk_a_load_i32(&sockets.readers[0]) &&
        uk_a_load_i32(&sockets.readers[1])) {
        udp_send_packet(31);
        sockets.stage++;
    }
    return NULL;
}

static const char *kwsock_ack(const char *log, int idle)
{
    if (sockets.dns) {
        if (!sockets.stage && strstr(log, "kwsock dns-ready")) {
            sockets.stage++;
            return sockets.http_port;
        }
        return NULL;
    }
    if (sockets.interfaces || !strcmp(sockets.probe, "unreachable"))
        return NULL;
    if (sockets.order)
        return order_ack(log);
    if (sockets.io || sockets.options || sockets.netns || sockets.exec_probe || sockets.smp || sockets.ipv6)
        return NULL;
    if (sockets.datagram)
        return datagram_ack(log);
    if (sockets.serving || sockets.listen_denied || sockets.accept_denied)
        return server_ack(log);
    if (sockets.close_probe)
        return sockets.early_close ? NULL : close_ack(log);
    if (sockets.connect || sockets.tcp)
        return tcp_ack(log);
    if (sockets.blocking || sockets.epoll)
        return wait_probe(log, idle);
    if (sockets.events) {
        if (!sockets.stage && strstr(log, "kwsock quiet 1")) {
            sockets.quiet_irqs = uk_a_load_i32(&sockets.irqs);
            sockets.stage++;
            return "ok\n";
        }
        if (idle && (sockets.stage == 1 || sockets.stage == 2)) {
            const char *marker = sockets.stage == 1 ? "kwsock event-0 " : "kwsock event-1 ";
            const char *p = strstr(log, marker);
            if (p && strchr(p, '\n')) {
                SOCK_CHECK(uk_a_load_i32(&sockets.readable) == (int)sockets.stage - 1);
                if (sockets.stage == 1) {
                    SOCK_CHECK(sockets.quiet_irqs == uk_a_load_i32(&sockets.irqs));
                    udp_start(strtol(p + strlen(marker), NULL, 10));
                } else {
                    udp_send_packet(31);
                }
                sockets.stage++;
            }
        }
        return NULL;
    }
    if (sockets.udp) {
        static const int sizes[] = {31, 0, 29, 17};
        if (sockets.control || (sockets.denied && sockets.stage) ||
            sockets.stage > sizeof(sizes) / sizeof(sizes[0]))
            return NULL;
        char marker[32] = "kwsock udp-port ";
        if (sockets.stage)
            snprintf(marker, sizeof(marker), "kwsock udp-next %d", sizes[sockets.stage - 1]);
        const char *p = strstr(log, marker);
        if (!p || !strchr(p, '\n'))
            return NULL;
        SOCK_CHECK(sockets.inspect(sockets.ctx, 0) == 1);
        if (!sockets.stage++)
            return udp_start(strtol(p + strlen(marker), NULL, 10));
        int size = sizes[sockets.stage - 2];
        if (size == 0)
            udp_receive_packet(sizeof(udp_peer.data));
        if (size == 29)
            udp_receive_packet(0);
        udp_send_packet(size);
        return "ok\n";
    }
    if (sockets.disabled || sockets.stage == sizeof(phases) / sizeof(phases[0]))
        return NULL;
    unsigned i = sockets.stage;
    const char *p = strstr(log, phases[i].marker);
    if (!p || !strchr(p, '\n'))
        return NULL;
    long live = strtol(p + strlen(phases[i].marker), NULL, 10);
    SOCK_CHECK(live == phases[i].live);
    int created = uk_a_load_i32(&sockets.creates);
    int closed = uk_a_load_i32(&sockets.closes);
    printf("HOST %slive=%ld created=%d closed=%d\n", phases[i].marker, live, created, closed);
    SOCK_CHECK(sockets.inspect(sockets.ctx, 0) == live && created - closed == live);
    SOCK_CHECK(created == phases[i].creates);
    if (live == SOCKET_POLICY_LIMIT) {
        SOCK_CHECK(uk_a_load_i32(&sockets.policy_denials) == 1);
#ifdef _WIN32
        FILE *file;
        SOCK_CHECK(!fopen_s(&file, "NUL", "rb"));
#else
        FILE *file = fopen("/dev/null", "rb");
#endif
        SOCK_CHECK(file && !fclose(file));
    }
    sockets.stage++;
    return "ok\n";
}

static void kwsock_verify(const char *log, uint32_t cpus)
{
    SOCK_CHECK(sockets.stopped && sockets.detached && !strstr(log, "kwsock FAIL"));
    char marker[64];
    snprintf(marker, sizeof(marker), "kwsock %s PASS", sockets.probe);
    SOCK_CHECK(strstr(log, marker));
    int created = uk_a_load_i32(&sockets.creates), closed = uk_a_load_i32(&sockets.closes);
    int irqs = uk_a_load_i32(&sockets.irqs), arms = uk_a_load_i32(&sockets.arms);
    int done = uk_a_load_i32(&sockets.done);
    printf("HOST %s monitor=%d init=%d arms=%d irqs=%d readable=%d close_done=%d\n",
           sockets.probe, sockets.monitor_state, uk_a_load_i32(&sockets.init),
           arms, irqs, uk_a_load_i32(&sockets.readable), done);
    SOCK_CHECK(done == uk_a_load_i32(&sockets.pending));
    if (sockets.io || sockets.options || sockets.netns || sockets.exec_probe) {
        int accepted = uk_a_load_i32(&server.accepted);
        SOCK_CHECK(accepted == (sockets.options ? 2 : sockets.exec_probe ? 0 : 1));
        if (sockets.netns || sockets.exec_probe)
            SOCK_CHECK(created == (sockets.netns ? 14 : 5));
        SOCK_CHECK(created + accepted == closed && arms == closed && !sockets.live);
        SOCK_CHECK(sockets.monitor_state == 1);
        return;
    }
    if (sockets.serving || sockets.listen_denied || sockets.accept_denied) {
        int expected = sockets.serving ? 5 * (int)cpus : 1;
        int accepted = uk_a_load_i32(&server.accepted);
        SOCK_CHECK(accepted == (sockets.serving ? expected : 0));
        SOCK_CHECK(created == expected && closed == created + accepted && !sockets.live);
        SOCK_CHECK(arms == closed && sockets.monitor_state == 1);
        SOCK_CHECK(tcp.cpu == (sockets.serving ? cpus : 0));
        SOCK_CHECK(tcp.step == (sockets.serving ? 0U : sockets.listen_denied ? 1U : 2U));
        return;
    }
    SOCK_CHECK(sockets.live == created + uk_a_load_i32(&server.accepted) - closed);
    if (sockets.close_probe) {
        int cores = cpus > 1 ? 2 : 1;
        int expected = sockets.early_close ? 2 : cores * 4;
        SOCK_CHECK(created == expected && closed == expected);
        SOCK_CHECK(uk_a_load_i32(&closing.finished) == expected);
        SOCK_CHECK(uk_a_load_i32(&closing.emitted) == expected);
        if (sockets.early_close) {
            SOCK_CHECK(!done && !arms && strstr(log, "TEST CLOSE_DONE before wait"));
            SOCK_CHECK(strstr(log, "TEST delayed READY on orphan after reuse"));
        } else {
            SOCK_CHECK(sockets.monitor_state == 1 && arms == created);
            SOCK_CHECK(uk_a_load_i32(&closing.confirmed) == expected && closing.phase == 6U * cores);
        }
        printf("HOST close physical=%d controlled_batches=%d early=%d\n", closed, expected, sockets.early_close);
        return;
    }
    if (sockets.disabled || sockets.irq_fail) {
        SOCK_CHECK(!sockets.monitor_state && !created && !closed && !arms && !irqs);
        return;
    }
    if (sockets.arm_fail) {
        SOCK_CHECK(sockets.monitor_state == -12 && created == 1 && closed == 1 && !arms);
        return;
    }
    SOCK_CHECK(sockets.monitor_state == 1 && arms >= created);
    if (sockets.dns) {
        SOCK_CHECK(sockets.stage && created >= 6 && !sockets.live && arms == closed);
        SOCK_CHECK(strstr(log, "kwsock resolver missing /etc/resolv.conf"));
        dns_finish();
    } else if (sockets.interfaces || !strcmp(sockets.probe, "unreachable")) {
        SOCK_CHECK(created == 2 && closed == created && arms == created);
    } else if (sockets.ipv6) {
        SOCK_CHECK(created == 10 && uk_a_load_i32(&sockets.creates6) == 8);
        SOCK_CHECK(uk_a_load_i32(&server.accepted) == 4 && arms == 14 && closed == arms);
    } else if (sockets.smp) {
        unsigned workers = cpus > 1 ? cpus : 2;
        snprintf(marker, sizeof(marker), "kwsock smp cpus=%u workers=%u", cpus, workers);
        SOCK_CHECK(strstr(log, marker) && created == (int)workers * 8);
        SOCK_CHECK(arms == created && closed == created && !sockets.live);
    } else if (sockets.order) {
        SOCK_CHECK(created == 1 && arms == 1 && closed == 1 && uk_a_load_i32(&order_peer.confirmed));
        udp_close_peer();
    } else if (sockets.tcp || sockets.connect) {
        SOCK_CHECK(created == closed && created == (sockets.connect ? 7 : 2 * (int)tcp.cpu));
        tcp_finish(cpus);
    } else if (sockets.blocking || sockets.epoll) {
        SOCK_CHECK(created == 1 && closed == 1 && sockets.stage == (sockets.blocking ? 5U : 4U));
        if (sockets.blocking) {
            for (unsigned i = 0; i < cpus && i < 2; ++i)
                SOCK_CHECK(uk_a_load_i32(&sockets.restarts[i]) >= 2);
        }
        udp_finish(1);
    } else if (sockets.events) {
        SOCK_CHECK(created == 1 && closed == 1 && sockets.stage == 3);
        SOCK_CHECK(uk_a_load_i32(&sockets.readable) == 2 && irqs >= sockets.quiet_irqs + 2);
        udp_finish(1);
    } else if (sockets.datagram) {
        SOCK_CHECK(created == 1 && closed == 1 && sockets.stage == 5);
    } else if (sockets.udp) {
        SOCK_CHECK(uk_a_load_i32(&sockets.creates) == 1 && uk_a_load_i32(&sockets.closes) == 1);
        if (!sockets.control) {
            SOCK_CHECK(sockets.stage == (sockets.denied ? 1U : 5U));
            udp_finish(sockets.denied);
        }
    } else {
        SOCK_CHECK(sockets.stage == sizeof(phases) / sizeof(phases[0]));
        SOCK_CHECK(uk_a_load_i32(&sockets.policy_denials) == 2);
        SOCK_CHECK(uk_a_load_i32(&sockets.creates) == uk_a_load_i32(&sockets.closes) + 2);
    }
}
#undef SOCK_CHECK
