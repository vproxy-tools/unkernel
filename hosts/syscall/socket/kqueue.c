/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/event.h>
#include <sys/time.h>

int monitor_init(struct posix_monitor *m)
{
    m->queue = kqueue();
    if (m->queue < 0 || fcntl(m->queue, F_SETFD, FD_CLOEXEC) < 0)
        return socket_last_error();
    struct kevent ev;
    EV_SET(&ev, 0, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    return kevent(m->queue, &ev, 1, NULL, 0, NULL) < 0 ? socket_last_error() : 0;
}

void monitor_stop(struct host_context *ctx)
{
    struct posix_monitor *m = ctx->monitor;
    struct kevent ev;
    EV_SET(&ev, 0, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
    while (kevent(m->queue, &ev, 1, NULL, 0, NULL) < 0 && errno == EINTR)
        continue;
}

static int update_filters(struct host_context *ctx, struct host_socket *s, uint32_t want)
{
    struct posix_monitor *m = ctx->monitor;
    uint32_t *watch = &s->watching;
    /* With unread TCP data, retain EOF delivery without immediately
     * firing on the same bytes. EOF ignores the data low-water mark. */
    bool eof_only = (want & UK_SOCKET_RDHUP) && !(want & UK_SOCKET_IN);
    if (eof_only)
        want |= UK_SOCKET_IN;
    const uint32_t directions[] = { UK_SOCKET_IN, UK_SOCKET_OUT };
    for (unsigned i = 0; i < 2; ++i) {
        uint32_t bit = directions[i];
        if (!((*watch | want) & bit))
            continue;
        struct kevent ev;
        /* A fired EV_ONESHOT is already deleted. EV_ADD also replaces an
         * outstanding filter with the latest generation and rechecks it. */
        EV_SET(&ev, s->fd, i ? EVFILT_WRITE : EVFILT_READ,
               (want & bit) ? EV_ADD | EV_ONESHOT : EV_DELETE,
               !i && eof_only ? NOTE_LOWAT : 0, !i && eof_only ? INT_MAX : 0,
               (void *)(uintptr_t)s->token);
        if (kevent(m->queue, &ev, 1, NULL, 0, NULL) < 0 &&
            ((want & bit) || errno != ENOENT))
            return socket_last_error();
        *watch = (*watch & ~bit) | (want & bit);
    }
    return 0;
}

int monitor_remove(struct host_context *ctx, struct host_socket *s)
{
    int rc = update_filters(ctx, s, 0);
    s->watching = 0;
    return rc;
}

int monitor_update(struct host_context *ctx, struct host_socket *s, uint32_t want)
{
    struct posix_monitor *m = ctx->monitor;
    return m->failure ? m->failure : update_filters(ctx, s, want);
}

int monitor_wait(struct posix_monitor *m, struct posix_event *events)
{
    struct kevent ready[UK_SOCKET_MAX_EVENTS];
    int n = kevent(m->queue, NULL, 0, ready, UK_SOCKET_MAX_EVENTS, NULL);
    if (n < 0)
        return socket_last_error();
    for (int i = 0; i < n; ++i) {
        events[i].token = (uintptr_t)ready[i].udata;
        bool eof = (ready[i].flags & EV_EOF) != 0;
        bool read_eof = ready[i].filter == EVFILT_READ && eof;
        bool error = (ready[i].flags & EV_ERROR) || (eof && ready[i].fflags);
        events[i].mask = (error ? UK_SOCKET_ERR : 0) |
                         (read_eof ? UK_SOCKET_RDHUP : 0);
    }
    return n;
}
