/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include <errno.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

int monitor_init(struct posix_monitor *m)
{
    m->queue = epoll_create1(EPOLL_CLOEXEC);
    if (m->queue < 0)
        return socket_last_error();
    m->wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (m->wake < 0)
        return socket_last_error();
    struct epoll_event wake = { .events = EPOLLIN };
    return epoll_ctl(m->queue, EPOLL_CTL_ADD, m->wake, &wake) < 0 ? socket_last_error() : 0;
}

void monitor_stop(struct host_context *ctx)
{
    struct posix_monitor *m = ctx->monitor;
    uint64_t one = 1;
    while (write(m->wake, &one, sizeof(one)) < 0 && errno == EINTR)
        continue;
}

int monitor_remove(struct host_context *ctx, struct host_socket *s)
{
    struct posix_monitor *m = ctx->monitor;
    uint32_t *watch = &s->watching;
    if (*watch) {
        *watch = 0;
        if (epoll_ctl(m->queue, EPOLL_CTL_DEL, s->fd, NULL) < 0 && errno != ENOENT)
            return socket_last_error();
    }
    return 0;
}

int monitor_update(struct host_context *ctx, struct host_socket *s, uint32_t want)
{
    struct posix_monitor *m = ctx->monitor;
    if (m->failure)
        return m->failure;
    if (!want)
        return monitor_remove(ctx, s);
    /* EPOLLONESHOT disables both directions, even after one fired.
     * MOD with the complete current interest also checks the level. */
    uint32_t *watch = &s->watching;
    struct epoll_event ev = { .events = EPOLLONESHOT, .data.u64 = s->token };
    if (want & UK_SOCKET_IN)
        ev.events |= EPOLLIN;
    if (want & UK_SOCKET_OUT)
        ev.events |= EPOLLOUT;
    if (want & UK_SOCKET_RDHUP)
        ev.events |= EPOLLRDHUP;
    if (epoll_ctl(m->queue, *watch ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, s->fd, &ev) < 0)
        return socket_last_error();
    *watch = want;
    return 0;
}

int monitor_wait(struct posix_monitor *m, struct posix_event *events)
{
    struct epoll_event ready[UK_SOCKET_MAX_EVENTS];
    int n = epoll_wait(m->queue, ready, UK_SOCKET_MAX_EVENTS, -1);
    if (n < 0)
        return socket_last_error();
    for (int i = 0; i < n; ++i) {
        uint32_t flags = ready[i].events;
        events[i].token = ready[i].data.u64;
        events[i].mask = ((flags & EPOLLRDHUP) ? UK_SOCKET_RDHUP : 0) |
                         ((flags & EPOLLERR) ? UK_SOCKET_ERR : 0) |
                         ((flags & EPOLLHUP) ? UK_SOCKET_HUP : 0);
    }
    return n;
}
