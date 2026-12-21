/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#ifndef _WIN32
#include <sys/ioctl.h>
#endif

/* Call only after a completion indication. The kernel clears SO_ERROR
 * when queried. Keep its guest value until one application call takes it. */
static int read_error(struct host_socket *s, int fallback)
{
    int code = 0;
    address_len_t size = sizeof(code);
    if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, (char *)&code, &size) < 0)
        return socket_last_error();
    if (size != sizeof(code))
        return -5;
    s->pending_error = code ? -socket_error_code(code) : fallback;
    return 0;
}

static int take_error(struct host_socket *s)
{
    int error = s->pending_error;
    s->pending_error = 0;
    return error;
}

int tcp_sample(struct host_socket *s, uint32_t hint, uint32_t *mask)
{
    *mask = 0;
    if (s->state == TCP_FRESH)
        return 0;
    if (s->state == TCP_LISTENING)
        return tcp_poll(s, hint, mask);
    uint32_t level = 0;
    if (s->state == TCP_CONNECTING) {
        int rc = tcp_poll(s, hint, &level);
        if (rc || !(level & (UK_SOCKET_OUT | UK_SOCKET_ERR | UK_SOCKET_HUP)))
            return rc;
        int fallback = s->connect_error_hint;
        if (!fallback && (level & UK_SOCKET_ERR))
            fallback = 103; /* ECONNABORTED */
        rc = read_error(s, fallback);
        if (rc)
            return rc;
        s->state = s->pending_error ? TCP_FAILED : TCP_CONNECTED;
        s->connect_error_hint = 0;
        hint = 0;
    }
    if (s->state == TCP_CONNECTED && !s->reset) {
        int rc = tcp_poll(s, hint, &level);
        if (rc)
            return rc;
        if (level & UK_SOCKET_ERR) {
            /* An abort can be reported with a zero Winsock SO_ERROR. */
            rc = read_error(s, 104);
            if (rc)
                return rc;
            s->reset = true;
        }
        if (level & (UK_SOCKET_RDHUP | UK_SOCKET_HUP))
            s->fin = true;
        *mask = level & (UK_SOCKET_IN | UK_SOCKET_OUT);
    }
    if (s->state == TCP_FAILED || s->reset)
        *mask = UK_SOCKET_IN | UK_SOCKET_OUT | UK_SOCKET_HUP | UK_SOCKET_RDHUP;
    if (s->fin || s->eof || s->shut_rd) {
        *mask |= UK_SOCKET_IN | UK_SOCKET_RDHUP;
        if (s->shut_wr)
            *mask |= UK_SOCKET_HUP;
    }
    if (s->shut_wr)
        *mask |= UK_SOCKET_OUT;
    if (s->pending_error)
        *mask |= UK_SOCKET_ERR;
    return 0;
}

uint32_t tcp_interest(struct host_socket *s, uint32_t mask)
{
    if (s->state == TCP_LISTENING)
        return mask & (UK_SOCKET_ERR | UK_SOCKET_HUP) ? 0 : s->interest & UK_SOCKET_IN & ~mask;
    if (s->state == TCP_CONNECTING)
        return UK_SOCKET_OUT;
    if (s->state != TCP_CONNECTED || (mask & UK_SOCKET_HUP))
        return 0;
    /* A FIN is independent of readable payload. After FIN, backpressure
     * on the reverse direction can still require a writable watch. */
    return (s->interest | UK_SOCKET_RDHUP) & ~mask;
}

static int tcp_listen(struct host_socket *s, int backlog)
{
    if (s->state != TCP_FRESH && s->state != TCP_LISTENING)
        return -22;
    if (!s->bound) {
        const struct uk_socket_address any = { .family = s->ipv6 ? 10 : 2 };
        int rc = socket_bind(s, &any);
        if (rc)
            return rc;
    }
    if (listen(s->fd, backlog) < 0)
        return socket_last_error();
    s->state = TCP_LISTENING;
    return 0;
}

static int tcp_connect(struct host_socket *s, const struct uk_socket_address *a)
{
    if (s->state == TCP_LISTENING)
        return -106;
    if (s->state == TCP_CONNECTING)
        return -114; /* EALREADY */
    if (s->state == TCP_CONNECTED)
        return 0;
    if (s->state == TCP_FAILED)
        return s->pending_error ? -take_error(s) : -103;
    union host_address addr;
    address_len_t len = native_address(&addr, s, a);
    ++s->connect_count;
    if (!connect(s->fd, &addr.sa, len)) {
        s->bound = true;
        s->state = TCP_CONNECTED;
        return 0;
    }
    int rc = socket_last_error();
    if (rc == -115 || rc == -11 || rc == -114 || rc == -4) {
        s->bound = true;
        s->state = TCP_CONNECTING;
        return -115;
    }
    s->state = TCP_FAILED;
    return rc; /* Immediate failure is already delivered to the caller. */
}

static int tcp_shutdown(struct host_socket *s, int how)
{
    if (s->state != TCP_CONNECTED || s->reset)
        return -107;
    bool rd = how != 1 && !s->shut_rd;
    bool wr = how != 0 && !s->shut_wr;
    if (!rd && !wr)
        return 0;
#ifdef _WIN32
    int direction = rd && wr ? SD_BOTH : rd ? SD_RECEIVE : SD_SEND;
#else
    int direction = rd && wr ? SHUT_RDWR : rd ? SHUT_RD : SHUT_WR;
#endif
    if (shutdown(s->fd, direction) < 0)
        return socket_last_error();
    s->shut_rd |= rd;
    s->shut_wr |= wr;
    return 0;
}

static int tcp_send(struct host_socket *s, const uk_syscall_req_t *req)
{
    if (s->pending_error)
        return -take_error(s);
    if (s->state != TCP_CONNECTED || s->reset || s->shut_wr)
        return -32;
    if (!req->len)
        return 0;
    int flags = 0;
#ifdef __linux__
    flags = MSG_NOSIGNAL;
#endif
    int n = (int)send(s->fd, req->input, (int)req->len, flags);
    if (n >= 0)
        return n;
    int rc = socket_last_error();
    if (rc == -104 || rc == -103)
        s->reset = true;
    return rc == -108 || rc == -107 ? -32 : rc;
}

static int tcp_recv(struct host_socket *s, uk_syscall_req_t *req)
{
    if (s->state == TCP_FRESH || s->state == TCP_LISTENING)
        return -107;
    if (s->state == TCP_FAILED || s->eof)
        return -take_error(s);
    if (!req->len)
        return 0;
    /* FIN and even a pending reset may follow queued data. Let recv
     * deliver the prefix before reporting an error or permanent EOF. */
    int flags = (req->args.socket.flags & GUEST_PEEK) ? MSG_PEEK : 0;
    int n = (int)recv(s->fd, req->output, (int)req->len, flags);
    if (n > 0) {
        req->result.socket.copied = req->result.socket.packet_len = (uint32_t)n;
        return n;
    }
    if (!n || s->reset || s->shut_rd) {
        if (!n)
            s->fin = true;
        if (!flags)
            s->eof = true;
        return -take_error(s);
    }
    int rc = socket_last_error();
    if (rc == -104 || rc == -103)
        s->reset = true;
    return rc;
}

static int readable_bytes(struct host_socket *s)
{
    if (s->state == TCP_LISTENING)
        return -22;
    if (s->state != TCP_CONNECTED || s->eof)
        return 0;
#ifdef _WIN32
    u_long size;
    if (ioctlsocket(s->fd, FIONREAD, &size) == SOCKET_ERROR)
#else
    int size;
    if (ioctl(s->fd, FIONREAD, &size) < 0)
#endif
        return socket_last_error();
    return (int)size;
}

int tcp_call(struct host_socket *s, uint32_t op, uk_syscall_req_t *req)
{
    /* The caller may beat the event thread. Check for completion before
     * acting on cached state, before the queued event reaches the guest. */
    if (s->state == TCP_CONNECTING || op == UK_HOST_SOCKET_OP_GETOPT) {
        uint32_t mask;
        int rc = tcp_sample(s, 0, &mask);
        if (rc)
            return rc;
    }
    if (s->state == TCP_CONNECTING &&
        (op == UK_HOST_SOCKET_OP_SEND || op == UK_HOST_SOCKET_OP_RECV))
        return -11;
    switch (op) {
    case UK_HOST_SOCKET_OP_LISTEN:
        return tcp_listen(s, (int)req->args.socket.value);
    case UK_HOST_SOCKET_OP_CONNECT:
        return tcp_connect(s, &req->args.socket.addr);
    case UK_HOST_SOCKET_OP_GETOPT:
        return copy_option_int(req, take_error(s));
    case UK_HOST_SOCKET_OP_GETNAME:
        if (s->state != TCP_CONNECTED)
            return -107;
        return socket_name(s, true, &req->result.socket.addr);
    case UK_HOST_SOCKET_OP_SHUTDOWN:
        return tcp_shutdown(s, (int)req->args.socket.value);
    case UK_HOST_SOCKET_OP_READABLE_BYTES:
        return readable_bytes(s);
    case UK_HOST_SOCKET_OP_SEND:
        return tcp_send(s, req);
    case UK_HOST_SOCKET_OP_RECV:
        return tcp_recv(s, req);
    default:
        return -95;
    }
}
