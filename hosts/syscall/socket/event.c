/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include <string.h>
#ifdef _WIN32
#include "afd.h"
#endif

/* Notifications are serialized per VM but can nest across VMs. A callback
 * can release any VM already notifying on this thread. */
struct notification {
    struct host_context *ctx;
    struct notification *prev;
};
static _Thread_local struct notification *notifying;

static bool notifying_here(struct host_context *ctx)
{
    for (struct notification *n = notifying; n; n = n->prev)
        if (n->ctx == ctx)
            return true;
    return false;
}

static void signal_change(struct host_context *ctx)
{
#ifdef _WIN32
    WakeAllConditionVariable(&ctx->changed);
#else
    pthread_cond_broadcast(&ctx->changed);
#endif
}

static void wait_change(struct host_context *ctx)
{
#ifdef _WIN32
    SleepConditionVariableSRW(&ctx->changed, &ctx->socket_lock, INFINITE, 0);
#else
    pthread_cond_wait(&ctx->changed, &ctx->socket_lock);
#endif
}

static bool pending(struct host_context *ctx)
{
    return ctx->init_pending || ctx->ready_head;
}

/* Synchronous snapshots update the level without losing pending edges. */
void socket_enqueue(struct host_context *ctx, struct host_socket *s)
{
    if (s->ready_prev || ctx->ready_head == s)
        return;
    s->ready_prev = ctx->ready_tail;
    if (ctx->ready_tail)
        ctx->ready_tail->ready_next = s;
    else
        ctx->ready_head = s;
    ctx->ready_tail = s;
}

void socket_unqueue(struct host_context *ctx, struct host_socket *s)
{
    if (s->ready_prev)
        s->ready_prev->ready_next = s->ready_next;
    else if (ctx->ready_head == s)
        ctx->ready_head = s->ready_next;
    else
        return;
    if (s->ready_next)
        s->ready_next->ready_prev = s->ready_prev;
    else
        ctx->ready_tail = s->ready_prev;
    s->ready_next = s->ready_prev = NULL;
}

/* Publish immutable records under socket_lock before dropping the lock for
 * the IRQ. A full ring keeps the remaining nodes on the ready list. Only
 * unpublished edges may be coalesced or removed by close. */
static bool publish_events(struct host_context *ctx)
{
    struct uk_socket_ring *ring = ctx->socket_ring;
    bool notify = false;
    uint32_t tail;
    while (ring && pending(ctx) && host_ring_space(&ring->state, &tail)) {
        struct uk_host_socket_event *event = &ring->entries[tail % UK_RING_CAPACITY];
        if (ctx->init_pending) {
            ctx->init_pending = false;
            *event = (struct uk_host_socket_event){ .kind = UK_HOST_SOCKET_EVENT_INIT };
        } else {
            struct host_socket *s = ctx->ready_head;
            socket_unqueue(ctx, s);
            if (s->close_done) {
                *event = (struct uk_host_socket_event){
                    .kind = UK_HOST_SOCKET_EVENT_CLOSE_DONE, .token = s->token
                };
                socket_forget(ctx, s);
            } else {
                *event = (struct uk_host_socket_event){
                    .kind = UK_HOST_SOCKET_EVENT_READY, .token = s->token,
                    .seq = s->seq, .mask = s->mask, .edges = s->edges
                };
                s->edges = 0;
            }
        }
        notify |= host_ring_publish(&ring->state, tail);
    }
    return notify;
}

void socket_notify_with(struct host_context *ctx, bool file)
{
    host_lock(&ctx->socket_lock);
    ctx->file_irq |= file;
    while (!ctx->notifying && !host_stopping(ctx)) {
        uint32_t mask = ctx->file_irq ? 1U << UK_IRQ_FILE : 0;
        if (publish_events(ctx))
            mask |= 1U << UK_IRQ_SOCK;
        if (!mask)
            break;
        ctx->file_irq = false;
        ctx->notifying = true;
        uk_syscall_env_t env = ctx->env;
        host_unlock(&ctx->socket_lock);
        struct notification frame = { ctx, notifying };
        notifying = &frame;
        env.raise_irq(env.cookie, mask);
        notifying = frame.prev;
        host_lock(&ctx->socket_lock);
        ctx->notifying = false;
        signal_change(ctx);
        /* Another producer or a space notification may have arrived
         * while the callback ran without the lock. */
    }
    host_unlock(&ctx->socket_lock);
}

void socket_notify(struct host_context *ctx)
{
    socket_notify_with(ctx, false);
}

/* Perform first-use provider work on the initializer, including any
 * provider DLL loading done by the first socket(), outside socket_lock. */
static int start_provider(struct host_context *ctx)
{
    uint64_t generation;
    int rc = host_reserve(ctx, 1, &generation);
    if (rc)
        return rc;
    host_socket_t fd;
    rc = socket_open(ctx, ctx->initial_stream, ctx->initial_ipv6, &fd);
    /* A missing address family or V6ONLY option is local to that request.
     * Let each CREATE try its own family after the provider has warmed up. */
    if (rc == -97 || rc == -92 || rc == -93)
        rc = 0;
    else if (!rc)
        rc = socket_close(fd);
    host_release(ctx, 1);
    return rc;
}

/* This worker sleeps between the two independent lazy starts. It also
 * owns teardown, so release from a callback never has to join itself. */
#ifdef _WIN32
static DWORD WINAPI initialize(void *opaque)
#else
static void *initialize(void *opaque)
#endif
{
    struct host_context *ctx = opaque;
    host_lock(&ctx->socket_lock);
    while (!ctx->detaching) {
        bool provider = ctx->provider_state == -115;
        if (!provider && ctx->monitor_state != -115) {
            wait_change(ctx);
            continue;
        }
        host_unlock(&ctx->socket_lock);
        bool attempt = !host_stopping(ctx);
        int rc = -108;
        if (attempt)
            rc = provider ? start_provider(ctx) : monitor_start(ctx);
        if (!provider && !rc && !host_publish_monitor(ctx))
            monitor_stop(ctx);
        host_lock(&ctx->socket_lock);
        int32_t *starts = provider ? &ctx->provider_starts : &ctx->monitor_starts;
        if (attempt && *starts < INT32_MAX)
            ++*starts;
        int *state = provider ? &ctx->provider_state : &ctx->monitor_state;
        /* Native EINPROGRESS cannot be used as a completed result: it
         * is the internal command to start work on this thread. */
        if (rc == -115)
            rc = -11;
        *state = rc ? rc : 1;
        ctx->init_pending = true;
        host_unlock(&ctx->socket_lock);
        socket_notify(ctx);
        host_lock(&ctx->socket_lock);
    }
    while (ctx->notifying)
        wait_change(ctx);
    bool release = ctx->self_release;
    bool running = ctx->monitor_state == 1;
    host_unlock(&ctx->socket_lock);
    if (running)
        monitor_destroy(ctx);
    if (release) {
#ifdef _WIN32
        CloseHandle(ctx->initializer);
#else
        pthread_detach(pthread_self());
#endif
        host_destroy(ctx);
    }
    return 0;
}

static int start_task(struct host_context *ctx, int *state)
{
    if (host_stopping(ctx))
        return -108;
    if (*state)
        return *state == 1 ? 0 : *state;
    if (!ctx->started) {
#ifdef _WIN32
        ctx->initializer = CreateThread(NULL, 0, initialize, ctx, 0, NULL);
        if (!ctx->initializer)
            return -11;
#else
        if (pthread_create(&ctx->initializer, NULL, initialize, ctx))
            return -11;
#endif
        ctx->started = true;
    }
    *state = -115;
    signal_change(ctx);
    return -115;
}

int socket_start_provider(struct host_context *ctx, bool stream, bool ipv6)
{
    if (!ctx->provider_state) {
        ctx->initial_stream = stream;
        ctx->initial_ipv6 = ipv6;
    }
    return start_task(ctx, &ctx->provider_state);
}

void host_socket_stop(struct host_context *ctx)
{
    monitor_stop(ctx);
}

bool host_socket_detach(struct host_context *ctx)
{
    host_lock(&ctx->socket_lock);
    bool self = notifying_here(ctx);
    while (ctx->notifying && !self)
        wait_change(ctx);
    /* No new notifications after request_stop. Drop all runtime pointers
     * before the remaining cleanup is handed to an independent thread. */
    ctx->env.raise_irq = NULL;
    ctx->env.cookie = NULL;
    if (!ctx->started) {
        /* File-only IOCP notifications also use the guard above. */
        host_unlock(&ctx->socket_lock);
        return false;
    }
    bool defer = self || ctx->provider_state == -115 || ctx->monitor_state == -115;
#ifdef _WIN32
    /* Cancellation can outlive the VM. Only the IOCP consumer may retire
     * the original poll, including a packet already queued before stop. */
    if (ctx->monitor_state == 1 && uk_afd_pending(ctx))
        defer = true;
#endif
    ctx->self_release = defer;
    ctx->detaching = true;
    signal_change(ctx);
    host_unlock(&ctx->socket_lock);
    if (!defer) {
#ifdef _WIN32
        WaitForSingleObject(ctx->initializer, INFINITE);
        CloseHandle(ctx->initializer);
#else
        pthread_join(ctx->initializer, NULL);
#endif
    }
    return defer;
}

int32_t uk_host_socket_monitor(void *opaque)
{
    struct host_context *ctx = opaque;
    if (!ctx)
        return -22;
    host_lock(&ctx->socket_lock);
    int state = ctx->monitor_state;
    host_unlock(&ctx->socket_lock);
    return state == -115 ? 0 : state;
}

int32_t uk_host_socket_starts(void *opaque, uint32_t op)
{
    struct host_context *ctx = opaque;
    if (!ctx || (op != UK_HOST_SOCKET_OP_CREATE && op != UK_HOST_SOCKET_OP_ARM))
        return -22;
    host_lock(&ctx->socket_lock);
    int32_t count = op == UK_HOST_SOCKET_OP_CREATE ? ctx->provider_starts : ctx->monitor_starts;
    host_unlock(&ctx->socket_lock);
    return count;
}

int32_t uk_host_socket_fail_start(void *opaque, int32_t error)
{
    struct host_context *ctx = opaque;
    if (!ctx || error >= 0 || error == -115 || error < -4095)
        return -22;
    host_lock(&ctx->socket_lock);
    int rc = ctx->monitor_state ? -22 : 0;
    if (!rc)
        ctx->fail_start = error;
    host_unlock(&ctx->socket_lock);
    return rc;
}

/* A zero-time sample is never a wait mechanism. The OS one-shot
 * subscription supplies future wakeups. No TCP readiness before connect. */
static int sample(struct host_socket *s, uint32_t hint, uint32_t *mask)
{
    if (s->stream)
        return tcp_sample(s, hint, mask);
    int rc = udp_poll(s, hint, mask);
    if (!rc && s->pending_error)
        *mask |= UK_SOCKET_ERR;
    return rc;
}

void socket_fault(struct host_context *ctx, struct host_socket *s, int error)
{
    if (s->closing || s->fault)
        return;
    s->fault = error;
    s->want = 0;
    s->mask = UK_SOCKET_ERR | UK_SOCKET_HUP;
    if (s->armed) {
        s->edges |= s->mask;
        socket_enqueue(ctx, s);
    }
    ++s->seq;
}

static void apply_level(struct host_context *ctx, struct host_socket *s, uint32_t mask)
{
    if (s->armed && s->seq)
        s->edges |= (mask & ~s->mask) &
                    (s->interest | UK_SOCKET_ERR | UK_SOCKET_HUP | UK_SOCKET_RDHUP);
    if (s->edges)
        socket_enqueue(ctx, s);
    s->mask = mask;
    ++s->seq;
    if (!s->armed)
        return;
    if (s->stream)
        s->want = tcp_interest(s, mask);
    else {
        /* A connected datagram socket can receive asynchronous errors
         * even when the application only requested write readiness. */
        uint32_t interest = s->interest | (s->udp_connected ? UK_SOCKET_IN : 0);
        s->want = mask & (UK_SOCKET_ERR | UK_SOCKET_HUP) ? 0 : interest & ~mask;
    }
    int rc = monitor_update(ctx, s, s->want);
    if (rc)
        socket_fault(ctx, s, rc);
}

static void refresh(struct host_context *ctx, struct host_socket *s, uint32_t hint,
                    uint32_t blocked)
{
    if (s->closing || s->fault || host_stopping(ctx))
        return;
    uint32_t mask;
    int rc = sample(s, hint, &mask);
    if (rc) {
        socket_fault(ctx, s, rc);
        return;
    }
    /* EAGAIN itself observed a low level. If readiness already returned
     * between the syscall and sample, it is a new edge even when the
     * previous published snapshot still had this direction set. */
    s->mask &= ~blocked;
    uint32_t watching = s->want & ~blocked;
    apply_level(ctx, s, mask);
    if (s->fault || !(s->want & ~watching))
        return;
    /* One bounded recheck after requesting a new direction. This covers
     * arrivals between sampling and registration, including while IOCP
     * is cancelling an earlier subscription. Later arrivals use the OS
     * one-shot watch. Keep the other direction and any pending edges. */
    rc = sample(s, 0, &mask);
    if (rc)
        socket_fault(ctx, s, rc);
    else if (mask != s->mask)
        apply_level(ctx, s, mask);
}

void socket_ready(struct host_context *ctx, struct host_socket *s, uint32_t mask)
{
    refresh(ctx, s, mask, 0);
}

int socket_snapshot(struct host_context *ctx, struct host_socket *s,
                    struct uk_socket_result *out, uint32_t blocked)
{
    refresh(ctx, s, 0, blocked);
    out->mask = s->mask;
    out->seq = s->seq;
    return s->fault;
}

int64_t uk_host_socket_arm(void *opaque, uk_syscall_req_t *req)
{
    struct host_context *ctx = opaque;
    int rc = socket_header(ctx, req, UK_HOST_SOCKET_OP_ARM);
    if (rc)
        return rc;
    struct uk_socket_args allowed = { .flags = req->args.socket.flags };
    if (req->len || req->input || req->output ||
        (allowed.flags & ~(UK_SOCKET_IN | UK_SOCKET_OUT)) ||
        memcmp(&allowed, &req->args.socket, sizeof(allowed)))
        return -22;
    req->result.socket = (struct uk_socket_result){0};
    host_lock(&ctx->socket_lock);
    struct host_socket *s = socket_lookup(ctx, req->token);
    rc = !s || s->closing ? -9 : start_task(ctx, &ctx->monitor_state);
    if (!rc) {
        s->armed = true;
        s->interest = allowed.flags;
        rc = socket_snapshot(ctx, s, &req->result.socket, 0);
    }
    host_unlock(&ctx->socket_lock);
    socket_notify(ctx);
    return rc;
}

int64_t uk_host_socket_ring(void *opaque, uk_syscall_req_t *req)
{
    struct host_context *ctx = opaque;
    int rc = socket_header(ctx, req, UK_HOST_SOCKET_OP_RING);
    if (rc)
        return rc;
    const struct uk_socket_args empty = {0};
    if (req->input || req->token || req->request_id ||
        memcmp(&empty, &req->args.socket, sizeof(empty)))
        return -22;

    host_lock(&ctx->socket_lock);
    if (host_stopping(ctx))
        rc = -108;
    else if (req->len || req->output) {
        if (ctx->socket_ring)
            rc = -16;
        else if (!host_ring_valid(req, sizeof(*ctx->socket_ring)))
            rc = -22;
        else
            ctx->socket_ring = req->output;
    } else if (!ctx->socket_ring) {
        rc = -22;
    } else {
        host_ring_exchange(&ctx->socket_ring->state.waiting, 0);
    }
    host_unlock(&ctx->socket_lock);
    if (!rc && !req->len)
        socket_notify(ctx);
    return rc;
}
