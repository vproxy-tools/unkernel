/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Per-instance wrappers for the desktop and iOS isolation probes. */
#pragma once

static struct iso_instance {
    uk_syscall_table_t host;
    uk_socket_syscalls_t net;
    uk_syscall_fn real[UK_HOST_SOCKET_OP_RING + 1];
    struct uk_socket_ring *ring;
    uint32_t seen;
    uk_syscall_env_t env;
    void *ctx;
    uk_atomic_i64_t first;
    uk_atomic_i32_t attached, stops, stopped, detached, active, notifying;
    uk_atomic_i32_t irqs, waits, blocked_after, replies, reads, writable;
    uk_atomic_i32_t creates, policy_denials, binds, listens, arms, closes, udp_sent, udp_read;
    int live_at_stop, irqs_at_stop;
} iso_trace[2];
static _Thread_local struct iso_instance *iso_source;

static int iso_irqs(unsigned i) { return uk_a_load_i32(&iso_trace[i].irqs); }
static int iso_waits(unsigned i) { return uk_a_load_i32(&iso_trace[i].waits); }
static int iso_replies(unsigned i) { return uk_a_load_i32(&iso_trace[i].replies); }
static int iso_blocked_after(unsigned i) { return uk_a_load_i32(&iso_trace[i].blocked_after); }

static void iso_irq(void *cookie, uint32_t mask)
{
    struct iso_instance *t = cookie;
    CHECK((t == &iso_trace[0] || t == &iso_trace[1]) && mask == (1U << UK_IRQ_SOCK));
    uk_a_inc_i32(&t->notifying);
    CHECK(!uk_a_load_i32(&t->stopped));
    /* The backend serializes publication with this notification. Observe
     * the connect edge before waking the guest, without moving its head. */
    CHECK(t->ring);
    if (!uk_a_load_i32(&t->writable)) {
        uint32_t tail = uk_a_load_acq_u32(&t->ring->state.tail);
        CHECK(tail - t->seen <= UK_RING_CAPACITY);
        while (t->seen != tail) {
            const struct uk_host_socket_event *e = &t->ring->entries[t->seen++ % UK_RING_CAPACITY];
            if (e->kind == UK_HOST_SOCKET_EVENT_READY && (e->edges & UK_SOCKET_OUT) &&
                e->token == (uint64_t)uk_a_load_i64(&t->first))
                uk_a_xchg_i32(&t->writable, 1);
        }
    }
    uk_a_inc_i32(&t->irqs);
    CHECK(!iso_source);
    iso_source = t;
    t->env.raise_irq(t->env.cookie, mask);
    iso_source = NULL;
    uk_a_dec_i32(&t->notifying);
}

static int32_t iso_attach(struct iso_instance *t, const uk_syscall_env_t *env, void **out)
{
    CHECK(env && env->groups == UK_SYSCALL_SOCKET && env->raise_irq && env->cookie);
    CHECK(uk_a_inc_i32(&t->attached) == 1);
    t->env = *env;
    uk_syscall_env_t traced = *env;
    traced.cookie = t;
    traced.raise_irq = iso_irq;
    int32_t rc = t->host.attach(&traced, &t->ctx);
    if (!rc) {
        CHECK(t->ctx && !sockets.inspect(t->ctx, 0) && !sockets.monitor(t->ctx));
        CHECK(!sockets.starts(t->ctx, UK_HOST_SOCKET_OP_CREATE));
        CHECK(!sockets.starts(t->ctx, UK_HOST_SOCKET_OP_ARM));
        CHECK(!t->ring);
        *out = t;
    }
    return rc;
}

static void iso_stop(void *opaque)
{
    struct iso_instance *t = opaque;
    CHECK(uk_a_inc_i32(&t->stops) == 1);
    t->live_at_stop = sockets.inspect(t->ctx, 0);
    CHECK(sockets.starts(t->ctx, UK_HOST_SOCKET_OP_CREATE) == 1);
    CHECK(sockets.starts(t->ctx, UK_HOST_SOCKET_OP_ARM) == 1);
    t->host.request_stop(t->ctx);
    t->irqs_at_stop = uk_a_load_i32(&t->irqs);
    uk_a_xchg_i32(&t->stopped, 1);
}

static void iso_detach(void *opaque)
{
    struct iso_instance *t = opaque;
    CHECK(uk_a_load_i32(&t->stopped) && !uk_a_load_i32(&t->active));
    CHECK(!uk_a_load_i32(&t->detached));
    t->host.detach(t->ctx);
    CHECK(!uk_a_load_i32(&t->notifying));
    t->ctx = NULL;
    CHECK(uk_a_inc_i32(&t->detached) == 1);
}

static int64_t iso_call(struct iso_instance *t, uk_syscall_req_t *req)
{
    uk_a_inc_i32(&t->active);
    CHECK(!uk_a_load_i32(&t->detached) && req->group == UK_SYSCALL_SOCKET);
    CHECK(req->op <= UK_HOST_SOCKET_OP_RING && t->real[req->op]);
    if (req->op == UK_HOST_SOCKET_OP_RING && req->output) {
        CHECK(!t->ring && req->len == sizeof(*t->ring));
        t->ring = req->output;
        t->seen = t->ring->state.head;
        CHECK(t->seen == t->ring->state.tail && t->ring->state.armed == 1 && !t->ring->state.waiting);
    }
    CHECK(t->ring);
    uk_syscall_fn fn = t->real[req->op];
    int64_t rc = t == &iso_trace[0] && req->op == UK_HOST_SOCKET_OP_CREATE
        ? policy_create(t->ctx, req, fn, &t->policy_denials) : fn(t->ctx, req);
    uint64_t first = (uint64_t)uk_a_load_i64(&t->first);
    switch (req->op) {
    case UK_HOST_SOCKET_OP_RING:
        CHECK(!rc);
        break;
    case UK_HOST_SOCKET_OP_CREATE:
        if (!rc) {
            uint64_t token = req->result.socket.token;
            int n = uk_a_inc_i32(&t->creates);
            CHECK(token && token != UINT64_MAX && sockets.inspect(t->ctx, token) > 0);
            CHECK(req->args.socket.type == (n <= 2 ? 1U : 2U));
            if (n == 1)
                CHECK(!uk_a_cas_i64(&t->first, 0, (int64_t)token));
        } else {
            CHECK((rc == -115 || rc == -24) && !req->result.socket.token);
        }
        break;
    case UK_HOST_SOCKET_OP_ARM:
        if (!rc)
            uk_a_inc_i32(&t->arms);
        break;
    case UK_HOST_SOCKET_OP_BIND:
        CHECK(!rc);
        uk_a_inc_i32(&t->binds);
        break;
    case UK_HOST_SOCKET_OP_LISTEN:
        CHECK(t == &iso_trace[1] && !rc);
        uk_a_inc_i32(&t->listens);
        break;
    case UK_HOST_SOCKET_OP_SEND:
        if (rc > 0) {
            CHECK(rc == (req->token == first ? 1 : 4));
            uk_a_inc_i32(req->token == first ? &t->replies : &t->udp_sent);
        }
        break;
    case UK_HOST_SOCKET_OP_RECV:
        if (req->token == first && rc == -11) {
            uk_a_inc_i32(&t->waits);
            uk_a_xchg_i32(&t->blocked_after, uk_a_load_i32(&t->replies));
        } else if (rc > 0) {
            CHECK(rc == (req->token == first ? 1 : 4));
            uk_a_inc_i32(req->token == first ? &t->reads : &t->udp_read);
        }
        break;
    case UK_HOST_SOCKET_OP_CLOSE:
        CHECK((!rc || rc == UK_SOCKET_CLOSE_PENDING) && sockets.inspect(t->ctx, req->token) == -9);
        uk_a_inc_i32(&t->closes);
        break;
    }
    uk_a_dec_i32(&t->active);
    return rc;
}

/* Each copied subtable must stay paired with its own runtime context. */
static int32_t iso_attach_a(const uk_syscall_env_t *env, void **out)
{
    return iso_attach(&iso_trace[0], env, out);
}

static int32_t iso_attach_b(const uk_syscall_env_t *env, void **out)
{
    return iso_attach(&iso_trace[1], env, out);
}

static int64_t iso_call_a(void *ctx, uk_syscall_req_t *req)
{
    CHECK(ctx == &iso_trace[0]);
    return iso_call(ctx, req);
}

static int64_t iso_call_b(void *ctx, uk_syscall_req_t *req)
{
    CHECK(ctx == &iso_trace[1]);
    return iso_call(ctx, req);
}

static uk_syscall_table_t iso_table(unsigned i, uk_syscall_table_t host)
{
    CHECK(i < 2 && host.socket && !host.file);
    struct iso_instance *t = &iso_trace[i];
    CHECK(!t->host.attach);
    t->host = host;
    t->net = *host.socket;
#define ISO_SLOT(field, op) do { \
    t->real[UK_HOST_SOCKET_OP_##op] = t->net.field; \
    if (t->net.field) t->net.field = i ? iso_call_b : iso_call_a; \
} while (0)
    ISO_SLOT(create, CREATE);
    ISO_SLOT(accept, ACCEPT);
    ISO_SLOT(close, CLOSE);
    ISO_SLOT(bind, BIND);
    ISO_SLOT(listen, LISTEN);
    ISO_SLOT(connect, CONNECT);
    ISO_SLOT(getname, GETNAME);
    ISO_SLOT(shutdown, SHUTDOWN);
    ISO_SLOT(send, SEND);
    ISO_SLOT(recv, RECV);
    ISO_SLOT(readable_bytes, READABLE_BYTES);
    ISO_SLOT(getopt, GETOPT);
    ISO_SLOT(setopt, SETOPT);
    ISO_SLOT(arm, ARM);
    ISO_SLOT(ring, RING);
#undef ISO_SLOT
    if (!i)
        t->net.listen = NULL;
    host.socket = &t->net;
    host.attach = i ? iso_attach_b : iso_attach_a;
    host.request_stop = iso_stop;
    host.detach = iso_detach;
    return host;
}

static void iso_poison(unsigned i)
{
    CHECK(i < 2 && uk_a_load_i32(&iso_trace[i].attached) == 1);
    memset(&iso_trace[i].net, 0, sizeof(iso_trace[i].net));
}

static void iso_ready(unsigned i)
{
    struct iso_instance *t = &iso_trace[i];
    int created = uk_a_load_i32(&t->creates);
    CHECK(t->ctx && !t->net.create && sockets.monitor(t->ctx) == 1);
    CHECK(iso_irqs(i) > 0 && iso_replies(i) == 1 && iso_waits(i) > 0 && iso_blocked_after(i) == 1);
    CHECK(uk_a_load_i32(&t->binds) == 1 && uk_a_load_i32(&t->listens) == (int)i);
    CHECK(uk_a_load_i32(&t->closes) == 1 && uk_a_load_i32(&t->arms) == created);
    /* Both VMs closed a listener. Only A reached the test policy limit. */
    CHECK(created == (i ? 2 : SOCKET_POLICY_LIMIT + 1));
    CHECK(uk_a_load_i32(&t->policy_denials) == (i ? 0 : 1));
    CHECK(sockets.inspect(t->ctx, (uint64_t)uk_a_load_i64(&t->first)) == created - 1);
    printf("HOST isolation %c live=%d listen=%d\n", 'A' + i, created - 1, uk_a_load_i32(&t->listens));
}

static void iso_foreign(struct iso_instance *t, uint64_t token)
{
    uk_syscall_req_t req = {
        .size = sizeof(req), .group = UK_SYSCALL_SOCKET,
        .op = UK_HOST_SOCKET_OP_GETNAME, .token = token
    };
    CHECK(sockets.inspect(t->ctx, token) == -9);
    CHECK(t->real[req.op](t->ctx, &req) == -9);
    req.op = UK_HOST_SOCKET_OP_CLOSE;
    CHECK(t->real[req.op](t->ctx, &req) == -9);
    CHECK(sockets.inspect(t->ctx, (uint64_t)uk_a_load_i64(&t->first)) > 0);
}

static void iso_distinct(int sequential)
{
    struct iso_instance *a = &iso_trace[0], *b = &iso_trace[1];
    uint64_t first = (uint64_t)uk_a_load_i64(&a->first);
    uint64_t second = (uint64_t)uk_a_load_i64(&b->first);
    CHECK(first && second && first != second);
    if (sequential) {
        CHECK(uk_a_load_i32(&a->detached));
    } else {
        CHECK(a->ctx != b->ctx && a->env.cookie != b->env.cookie);
        iso_foreign(a, second);
    }
    iso_foreign(b, first);
}

static void iso_gone(unsigned i)
{
    struct iso_instance *t = &iso_trace[i];
    CHECK(uk_a_load_i32(&t->detached) == 1 && uk_a_load_i32(&t->attached) == 1);
    CHECK(uk_a_load_i32(&t->stops) == 1 && uk_a_load_i32(&t->stopped) == 1);
    CHECK(!t->ctx && !uk_a_load_i32(&t->active) && !uk_a_load_i32(&t->notifying));
    CHECK(iso_irqs(i) == t->irqs_at_stop && iso_replies(i) == (i ? 3 : 2));
    CHECK(uk_a_load_i32(&t->reads) == (i ? 3 : 1));
    CHECK(uk_a_load_i32(&t->udp_sent) == (i ? 2 : 0) && uk_a_load_i32(&t->udp_read) == (i ? 2 : 0));
    CHECK(uk_a_load_i32(&t->binds) == (i ? 3 : 1) && uk_a_load_i32(&t->listens) == (int)i);
    CHECK(uk_a_load_i32(&t->policy_denials) == (i ? 0 : 1));
    int created = uk_a_load_i32(&t->creates);
    CHECK(uk_a_load_i32(&t->arms) == created);
    CHECK(uk_a_load_i32(&t->closes) == (i ? 4 : 1));
    CHECK(i ? created == 4 && !t->live_at_stop :
              created == SOCKET_POLICY_LIMIT + 1 && t->live_at_stop == SOCKET_POLICY_LIMIT);
}
