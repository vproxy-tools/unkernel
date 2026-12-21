/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* The guest closes four sockets per CPU, one at a time. The first
 * three use controlled delivery. The last one exercises normal release. */
#pragma once

static struct {
    uk_atomic_i64_t token[8];
    uk_atomic_i32_t finished, emitted, confirmed;
    uint32_t after;
    unsigned phase;
    int awaiting;
} closing;

static uint64_t close_token(int i)
{
    SOCK_CHECK(i >= 0 && i < 8);
    uint64_t token = (uint64_t)uk_a_load_i64(&closing.token[i]);
    SOCK_CHECK(token);
    return token;
}

static void close_created(int i, uint64_t token)
{
    SOCK_CHECK(i >= 0 && i < 8);
    /* Rebinding the port must never revive an earlier token. */
    for (int j = 0; j < i; ++j) {
        uint64_t old = close_token(j);
        SOCK_CHECK(token != old && sockets.inspect(sockets.ctx, old) == -9);
    }
    SOCK_CHECK(!uk_a_cas_i64(&closing.token[i], 0, (int64_t)token));
}

/* Both an immediate close and the real backend's CLOSE_DONE land here.
 * Record the physical close exactly once, before any duplicate delivery. */
static int close_finished(uint64_t token)
{
    int i = uk_a_inc_i32(&closing.finished) - 1;
    SOCK_CHECK(token == close_token(i));
    sockets.driver->notify(sockets.driver->user_data);
    return i % 4 != 3;
}

static void close_inject(int index, int kind)
{
    SOCK_CHECK(uk_a_load_i32(&closing.finished) > index);
    struct uk_host_socket_event e = {.kind = (uint32_t)kind, .token = close_token(index)};
    uk_mutex_lock(&sockets.publish);
    struct uk_socket_ring *ring = sockets.guest;
    uint32_t tail = uk_a_load_acq_u32(&ring->state.tail);
    SOCK_CHECK(tail - uk_a_load_acq_u32(&ring->state.head) <= UK_RING_CAPACITY - 2);
    if (e.kind == UK_HOST_SOCKET_EVENT_READY) {
        e.seq = UINT64_MAX;
        e.mask = e.edges = UK_SOCKET_IN | UK_SOCKET_ERR;
    } else {
        SOCK_CHECK(e.kind == UK_HOST_SOCKET_EVENT_CLOSE_DONE);
        ring->entries[tail++ % UK_RING_CAPACITY] = e;
    }
    ring->entries[tail++ % UK_RING_CAPACITY] = e;
    closing.after = tail;
    uk_a_inc_i32(&closing.emitted);
    kwsock_publish(tail);
    uk_mutex_unlock(&sockets.publish);
}

static const char *close_ack(const char *log)
{
    static const struct close_step {
        const char *marker;
        int closed, live, index, event;
    } steps[] = {
        {"closing",      1, 0, 0, 0},
        {"reused",       1, 1, 0, UK_HOST_SOCKET_EVENT_READY},
        {"late",         2, 0, 0, UK_HOST_SOCKET_EVENT_CLOSE_DONE},
        {"resume-close", 2, 0, 1, UK_HOST_SOCKET_EVENT_CLOSE_DONE},
        {"pinned",       2, 1, 0, 0},
        {"garbage",      3, 0, 2, UK_HOST_SOCKET_EVENT_CLOSE_DONE},
    };
    unsigned cpu = closing.phase / 6;
    const struct close_step *step = &steps[closing.phase % 6];
    int first = (int)cpu * 4;
    char marker[64];
    snprintf(marker, sizeof(marker), "kwsock %s %u", step->marker, cpu);
    if (!strstr(log, marker))
        return NULL;
    if (closing.awaiting) {
        if (!kwsock_consumed(closing.after)) {
            /* A secondary can consume the event without waking CPU 0. */
            sockets.driver->notify(sockets.driver->user_data);
            return NULL;
        }
        SOCK_CHECK(uk_a_inc_i32(&closing.confirmed) == closing.awaiting);
        closing.awaiting = 0;
    } else {
        int want = first + step->closed;
        if (uk_a_load_i32(&closing.finished) < want || uk_a_load_i32(&sockets.closes) < want)
            return NULL;
        SOCK_CHECK(uk_a_load_i32(&closing.finished) == want && uk_a_load_i32(&sockets.closes) == want);
        SOCK_CHECK(sockets.inspect(sockets.ctx, 0) == step->live);
        if (step->live)
            SOCK_CHECK(sockets.inspect(sockets.ctx, close_token(want)) == 1);
        if (step->event) {
            closing.awaiting = uk_a_load_i32(&closing.emitted) + 1;
            close_inject(first + step->index, step->event);
            sockets.driver->notify(sockets.driver->user_data);
            return NULL;
        }
    }
    ++closing.phase;
    return "ok\n";
}
