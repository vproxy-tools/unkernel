/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "internal.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int socket_error_code(int code)
{
    switch (code) {
    case EPERM: return -1;
    case EINTR: return -4;
    case EBADF: return -9;
    case EAGAIN: return -11;
    case ENOMEM: return -12;
    case EACCES: return -13;
    case EFAULT: return -14;
    case ENODEV: return -19;
    case EINVAL: return -22;
    case ENFILE: return -23;
    case EMFILE: return -24;
    case EPIPE: return -32;
    case EDESTADDRREQ: return -89;
    case EMSGSIZE: return -90;
    case ENOPROTOOPT: return -92;
    case EPROTONOSUPPORT: return -93;
    case ESOCKTNOSUPPORT: return -94;
    case EOPNOTSUPP: return -95;
    case EAFNOSUPPORT: return -97;
    case EADDRINUSE: return -98;
    case EADDRNOTAVAIL: return -99;
    case ENETDOWN: return -100;
    case ENETUNREACH: return -101;
    case ENETRESET: return -102;
    case ECONNABORTED: return -103;
    case ECONNRESET: return -104;
    case ENOBUFS: return -105;
    case EISCONN: return -106;
    case ENOTCONN: return -107;
    case ESHUTDOWN: return -108;
    case ETIMEDOUT: return -110;
    case ECONNREFUSED: return -111;
    case EHOSTDOWN: return -112;
    case EHOSTUNREACH: return -113;
    case EALREADY: return -114;
    case EINPROGRESS: return -115;
    default: return -5;
    }
}

int socket_last_error(void)
{
    return socket_error_code(errno);
}

int socket_bind(struct host_socket *s, const struct uk_socket_address *a)
{
    union host_address addr;
    address_len_t len = native_address(&addr, s, a);
    if (bind(s->fd, &addr.sa, len) < 0)
        return socket_last_error();
    s->bound = true;
    return 0;
}

int socket_scope(uint32_t index)
{
    char name[IF_NAMESIZE];
    if (if_indextoname(index, name))
        return 0;
    return errno == ENXIO ? -19 : socket_last_error();
}

int socket_option(struct host_socket *s, bool set, int level, int option, int *value)
{
    /* No positive timeout crosses this boundary. close must never wait
     * for a peer to acknowledge data on a vCPU or the monitor thread. */
    struct linger linger = { .l_onoff = *value, .l_linger = 0 };
    bool is_linger = level == SOL_SOCKET && option == SO_LINGER;
    void *data = is_linger ? (void *)&linger : (void *)value;
    socklen_t len = is_linger ? sizeof(linger) : sizeof(*value);
    socklen_t actual = len;
    int rc = set ? setsockopt(s->fd, level, option, data, len)
                 : getsockopt(s->fd, level, option, data, &actual);
    if (rc < 0) {
#ifdef __linux__
        return -errno;
#else
        return socket_last_error();
#endif
    }
    if (set)
        return 0;
    if (actual != len)
        return -5;
    if (is_linger)
        *value = linger.l_onoff;
    return 0;
}

int udp_associate(struct host_socket *s, const struct uk_socket_address *peer)
{
    union host_address addr;
    address_len_t len = native_address(&addr, s, peer);
    if (connect(s->fd, &addr.sa, len) < 0) {
        int rc = socket_last_error();
#ifdef __APPLE__
        /* Darwin can detach the peer but reject AF_UNSPEC, reporting
         * EADDRNOTAVAIL for a mapped IPv4 peer or EAFNOSUPPORT otherwise.
         * Treat that as success only after verifying the state. */
        struct uk_socket_address previous;
        if (!peer->family && (rc == -97 || (s->ipv6 && rc == -99)) &&
            socket_name(s, true, &previous) == -107)
            rc = 0;
#endif
        if (rc)
            return rc;
    }
    s->udp_connected = peer->family != 0;
    return 0;
}

int udp_poll(struct host_socket *s, uint32_t hint, uint32_t *mask)
{
    struct pollfd p = { s->fd, POLLIN | POLLOUT, 0 };
    if (poll(&p, 1, 0) < 0)
        return socket_last_error();
    if (s->udp_connected || (p.revents & POLLERR) || (hint & UK_SOCKET_ERR)) {
        /* The event may predate consumption by a synchronous call. Only
         * the actual kernel error can create a new pending application error. */
        int code = 0;
        socklen_t len = sizeof(code);
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &code, &len) < 0)
            return socket_last_error();
        if (len != sizeof(code))
            return -5;
        if (code) {
            s->pending_error = -socket_error_code(code);
            if (poll(&p, 1, 0) < 0)
                return socket_last_error();
        }
    }
    if (p.revents & POLLNVAL)
        return -9;
    *mask = (p.revents & POLLIN ? UK_SOCKET_IN : 0) |
            (p.revents & POLLOUT ? UK_SOCKET_OUT : 0) |
            (p.revents & POLLHUP ? UK_SOCKET_HUP : 0);
    return 0;
}

int tcp_poll(struct host_socket *s, uint32_t hint, uint32_t *mask)
{
    if (s->state == TCP_LISTENING) {
        struct pollfd p = { s->fd, POLLIN, 0 };
        if (poll(&p, 1, 0) < 0)
            return socket_last_error();
        if (p.revents & POLLNVAL)
            return -9;
        *mask = (p.revents & POLLIN ? UK_SOCKET_IN : 0) |
                (p.revents & POLLERR ? UK_SOCKET_ERR : 0) |
                (p.revents & POLLHUP ? UK_SOCKET_HUP : 0);
        return 0;
    }
#ifdef __APPLE__
    /* Darwin reports EOF as POLLHUP on either filter. Combining them
     * hides POLLOUT after a peer FIN and mistakes local SHUT_WR for EOF. */
    struct pollfd rd = { s->fd, POLLIN, 0 }, wr = { s->fd, POLLOUT, 0 };
    if (poll(&rd, 1, 0) < 0 || poll(&wr, 1, 0) < 0)
        return socket_last_error();
    if ((rd.revents | wr.revents) & POLLNVAL)
        return -9;
    *mask = hint & (UK_SOCKET_RDHUP | UK_SOCKET_ERR);
    if (rd.revents & POLLIN)
        *mask |= UK_SOCKET_IN;
    if (rd.revents & POLLHUP)
        *mask |= UK_SOCKET_RDHUP;
    if (wr.revents & POLLOUT)
        *mask |= UK_SOCKET_OUT;
    if (((rd.revents | wr.revents) & POLLERR) ||
        ((wr.revents & POLLHUP) && !s->shut_wr))
        *mask |= UK_SOCKET_ERR;
#else
    struct pollfd p = { s->fd, POLLIN | POLLOUT, 0 };
#ifdef POLLRDHUP
    p.events |= POLLRDHUP;
#endif
    if (poll(&p, 1, 0) < 0)
        return socket_last_error();
    if (p.revents & POLLNVAL)
        return -9;
    *mask = hint & UK_SOCKET_RDHUP;
    if (p.revents & POLLIN)
        *mask |= UK_SOCKET_IN;
    if (p.revents & POLLOUT)
        *mask |= UK_SOCKET_OUT;
    if (p.revents & POLLERR)
        *mask |= UK_SOCKET_ERR;
    if (p.revents & POLLHUP)
        *mask |= UK_SOCKET_HUP;
#ifdef POLLRDHUP
    if (p.revents & POLLRDHUP)
        *mask |= UK_SOCKET_RDHUP;
#endif
#endif
    return 0;
}

static int configure(int fd, int *out)
{
    if (fd < 0)
        return socket_last_error();
#ifndef __linux__
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
        int rc = socket_last_error();
        close(fd);
        return rc;
    }
#endif
#ifdef __APPLE__
    int enabled = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) < 0) {
        int rc = socket_last_error();
        close(fd);
        return rc;
    }
#endif
    *out = fd;
    return 0;
}

int socket_open(struct host_context *ctx, bool stream, bool ipv6, int *out)
{
    (void)ctx;
    int type = stream ? SOCK_STREAM : SOCK_DGRAM;
#ifdef __linux__
    type |= SOCK_NONBLOCK | SOCK_CLOEXEC;
#endif
    int fd;
    int rc = configure(socket(ipv6 ? AF_INET6 : AF_INET, type,
                              stream ? IPPROTO_TCP : IPPROTO_UDP), &fd);
    if (rc)
        return rc;
    int only = 0;
    if (ipv6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only)) < 0) {
        rc = socket_last_error();
        close(fd);
        return rc;
    }
    *out = fd;
    return 0;
}

int socket_accept(int listener, int *out)
{
#ifdef __linux__
    return configure(accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC), out);
#else
    return configure(accept(listener, NULL, NULL), out);
#endif
}

int socket_close(int fd)
{
    /* Never retry close on a possibly reused descriptor. */
    return close(fd) < 0 ? socket_last_error() : 0;
}

int socket_check(const struct host_socket *s)
{
    int flags = fcntl(s->fd, F_GETFL);
    int fdflags = fcntl(s->fd, F_GETFD);
    int type;
    socklen_t len = sizeof(type);
    if (flags < 0 || !(flags & O_NONBLOCK) || fdflags < 0 || !(fdflags & FD_CLOEXEC) ||
        getsockopt(s->fd, SOL_SOCKET, SO_TYPE, &type, &len) < 0 ||
        type != (s->stream ? SOCK_STREAM : SOCK_DGRAM))
        return -5;
#ifdef __APPLE__
    int enabled;
    len = sizeof(enabled);
    if (getsockopt(s->fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, &len) < 0 || !enabled)
        return -5;
#endif
    return 0;
}

void socket_cleanup(struct host_context *ctx)
{
    (void)ctx;
}

static void *run_monitor(void *opaque)
{
    struct host_context *ctx = opaque;
    struct posix_monitor *m = ctx->monitor;
    struct posix_event events[UK_SOCKET_MAX_EVENTS];
    while (!host_stopping(ctx)) {
        int n = monitor_wait(m, events);
        if (n == -4)
            continue;
        host_lock(&ctx->socket_lock);
        if (n < 0) {
            m->failure = n;
            for (struct host_node *p = ctx->sockets.first; p; p = p->next) {
                struct host_socket *s = (struct host_socket *)p;
                if (s->token && s->armed)
                    socket_fault(ctx, s, n);
            }
        }
        for (int i = 0; i < n; ++i) {
            struct host_socket *s = socket_lookup(ctx, events[i].token);
            if (s && s->armed)
                socket_ready(ctx, s, events[i].mask);
        }
        host_unlock(&ctx->socket_lock);
        socket_notify(ctx);
        if (n < 0)
            break;
    }
    return NULL;
}

static void dispose_monitor(struct posix_monitor *m)
{
    if (m->wake >= 0)
        close(m->wake);
    if (m->queue >= 0)
        close(m->queue);
    free(m);
}

int monitor_start(struct host_context *ctx)
{
    struct posix_monitor *m = calloc(1, sizeof(*m));
    if (!m)
        return -12;
    m->queue = m->wake = -1;
    int rc = monitor_init(m);
    if (!rc) {
        ctx->monitor = m;
        /* Inject at thread creation, after acquiring all control fds. */
        if (!ctx->fail_start && !pthread_create(&m->thread, NULL, run_monitor, ctx))
            return 0;
        ctx->monitor = NULL;
        rc = ctx->fail_start ? ctx->fail_start : -11;
    }
    dispose_monitor(m);
    return rc;
}

void monitor_destroy(struct host_context *ctx)
{
    struct posix_monitor *m = ctx->monitor;
    pthread_join(m->thread, NULL);
    dispose_monitor(m);
    ctx->monitor = NULL;
}
