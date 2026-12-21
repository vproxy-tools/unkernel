/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include <netioapi.h>

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

int socket_error_code(int code)
{
    switch (code) {
    case WSAEINTR: return -4;
    case WSAEBADF:
    case WSAENOTSOCK: return -9;
    case WSAEWOULDBLOCK: return -11;
    case WSA_NOT_ENOUGH_MEMORY: return -12;
    case WSAEACCES: return -13;
    case WSAEFAULT: return -14;
    case WSAEINVAL: return -22;
    case WSAEMFILE: return -24;
    case WSAEDESTADDRREQ: return -89;
    case WSAEMSGSIZE: return -90;
    case WSAENOPROTOOPT: return -92;
    case WSAEPROTONOSUPPORT: return -93;
    case WSAESOCKTNOSUPPORT: return -94;
    case WSAEOPNOTSUPP:
    case WSAVERNOTSUPPORTED: return -95;
    case WSAEAFNOSUPPORT: return -97;
    case WSAEADDRINUSE: return -98;
    case WSAEADDRNOTAVAIL: return -99;
    case WSAENETDOWN:
    case WSASYSNOTREADY: return -100;
    case WSAENETUNREACH: return -101;
    case WSAENETRESET: return -102;
    case WSAECONNABORTED: return -103;
    case WSAECONNRESET: return -104;
    case WSAENOBUFS: return -105;
    case WSAEISCONN: return -106;
    case WSAENOTCONN: return -107;
    case WSAESHUTDOWN: return -108;
    case WSAETIMEDOUT: return -110;
    case WSAECONNREFUSED: return -111;
    case WSAEHOSTDOWN: return -112;
    case WSAEHOSTUNREACH: return -113;
    case WSAEALREADY: return -114;
    case WSAEINPROGRESS: return -115;
    default: return -5;
    }
}

int socket_last_error(void)
{
    return socket_error_code(WSAGetLastError());
}

int socket_scope(uint32_t index)
{
    NET_LUID luid;
    return ConvertInterfaceIndexToLuid(index, &luid) == NO_ERROR ? 0 : -19;
}

int socket_option(struct host_socket *s, bool set, int level, int option, int *value)
{
    bool buffer = level == SOL_SOCKET && (option == SO_SNDBUF || option == SO_RCVBUF);
    if (level == SOL_SOCKET && option == SO_REUSEADDR) {
        /* Winsock reuse can take over a live listener. Preserve the guest
         * setting while keeping the native bind exclusive. */
        if (set)
            s->reuseaddr = *value != 0;
        else
            *value = s->reuseaddr;
        return 0;
    }
    /* Only disabled and abortive (zero seconds) are representable. */
    bool is_linger = level == SOL_SOCKET && option == SO_LINGER;
    struct linger mode = { .l_onoff = set && *value != 0, .l_linger = 0 };
    char *data = is_linger ? (char *)&mode : (char *)value;
    int len = is_linger ? sizeof(mode) : sizeof(*value);
    if (set)
        return setsockopt(s->fd, level, option, data, len) == SOCKET_ERROR ? socket_last_error() : 0;
    /* Winsock may write just one byte for KEEPALIVE, NODELAY or V6ONLY. */
    *value = 0;
    int actual = len;
    if (getsockopt(s->fd, level, option, data, &actual) == SOCKET_ERROR)
        return socket_last_error();
    if (actual != len && (buffer || is_linger || actual != 1))
        return -5;
    if (!buffer)
        *value = is_linger ? mode.l_onoff != 0 : *value != 0;
    return 0;
}

static int udp_report_reset(SOCKET fd, BOOL enabled)
{
    DWORD bytes;
    if (WSAIoctl(fd, SIO_UDP_CONNRESET, &enabled, sizeof(enabled), NULL, 0,
                 &bytes, NULL, NULL) == SOCKET_ERROR)
        return socket_last_error();
    return 0;
}

int udp_associate(struct host_socket *s, const struct uk_socket_address *peer)
{
    bool connected = peer->family != 0;
    if (!connected && !s->udp_connected)
        return 0;
    /* Winsock validates the full socket-family length even for AF_UNSPEC,
     * including rollback of a connection to an IPv4-mapped peer. */
    union host_address addr, previous = {0};
    int len = native_address(&addr, s, peer);
    int previous_len = len;
    if (!connected && getpeername(s->fd, &previous.sa, &previous_len) == SOCKET_ERROR)
        return socket_last_error();
    if (connect(s->fd, &addr.sa, len) == SOCKET_ERROR)
        return socket_last_error();
    if (s->udp_connected == connected)
        return 0;
    /* The socket lock excludes sends between the association change and
     * the ICMP policy switch. Never leave a mismatched policy usable. */
    int rc = udp_report_reset(s->fd, connected);
    if (rc) {
        if (connect(s->fd, &previous.sa, previous_len) == SOCKET_ERROR) {
            s->udp_connected = connected;
            socket_fault(NULL, s, rc);
        }
        return rc;
    }
    s->udp_connected = connected;
    return 0;
}

/* Winsock leaves WSAECONNRESET at the head of the datagram queue on
 * MSG_PEEK. The caller just observed that error under the socket lock. */
int udp_consume_reset(struct host_socket *s)
{
    char byte;
    if (recv(s->fd, &byte, 1, 0) != SOCKET_ERROR)
        return -5;
    int rc = socket_last_error();
    return rc == -104 ? 0 : rc;
}

int udp_poll(struct host_socket *s, uint32_t hint, uint32_t *mask)
{
    /* AFD_RECEIVE also signals ICMP. A late packet can refer to an error
     * already delivered by a synchronous operation. Resample the queue. */
    (void)hint;
    *mask = 0;
    WSAPOLLFD p = { s->fd, POLLRDNORM | POLLWRNORM, 0 };
    if (WSAPoll(&p, 1, 0) == SOCKET_ERROR)
        return socket_last_error();
    if (p.revents & POLLNVAL)
        return -9;
    if (p.revents & POLLOUT)
        *mask |= UK_SOCKET_OUT;
    if (!(p.revents & (POLLIN | POLLERR)))
        return 0;
    for (;;) {
        char byte;
        if (recv(s->fd, &byte, 1, MSG_PEEK) >= 0) {
            *mask |= UK_SOCKET_IN;
            return 0;
        }
        int rc = socket_last_error();
        if (rc == -90) { /* WSAEMSGSIZE: a longer datagram remains queued. */
            *mask |= UK_SOCKET_IN;
            return 0;
        }
        if (rc != -104)
            return rc == -11 ? 0 : rc;
        if (s->pending_error)
            return 0;
        rc = udp_consume_reset(s);
        if (rc)
            return rc;
        s->pending_error = 111; /* ECONNREFUSED */
        /* One more peek distinguishes queued payload from another error. */
    }
}

int tcp_poll(struct host_socket *s, uint32_t hint, uint32_t *mask)
{
    *mask = 0;
    if (s->state == TCP_CONNECTING) {
        /* Winsock select distinguishes a failed connect in exceptfds.
         * A zero SO_ERROR alone cannot distinguish pending from success. */
        fd_set writable, failed;
        FD_ZERO(&writable);
        FD_ZERO(&failed);
        FD_SET(s->fd, &writable);
        FD_SET(s->fd, &failed);
        struct timeval now = {0};
        if (select(0, NULL, &writable, &failed, &now) == SOCKET_ERROR)
            return socket_last_error();
        if (failed.fd_count || (hint & UK_SOCKET_ERR))
            *mask = UK_SOCKET_ERR;
        else if (writable.fd_count || (hint & UK_SOCKET_OUT))
            *mask = UK_SOCKET_OUT;
        return 0;
    }
    if (s->state != TCP_CONNECTED && s->state != TCP_LISTENING)
        return 0;
    WSAPOLLFD p = { s->fd, POLLRDNORM, 0 };
    if (s->state == TCP_CONNECTED)
        p.events |= POLLWRNORM;
    if (WSAPoll(&p, 1, 0) == SOCKET_ERROR)
        return socket_last_error();
    if (p.revents & POLLNVAL)
        return -9;
    if (p.revents & POLLIN)
        *mask |= UK_SOCKET_IN;
    if (s->state == TCP_LISTENING) {
        /* An ACCEPT packet may outlive the last connection in the queue.
         * Only the current level determines whether accept can retry. */
        if (p.revents & POLLERR)
            *mask |= UK_SOCKET_ERR;
        if (p.revents & POLLHUP)
            *mask |= UK_SOCKET_HUP;
        *mask |= hint & (UK_SOCKET_ERR | UK_SOCKET_HUP);
        return 0;
    }
    if (p.revents & POLLOUT)
        *mask |= UK_SOCKET_OUT;
    /* WSAPoll keeps reporting HUP after peer FIN, even on a socket
     * whose reverse stream is still writable. Only recv confirms EOF. */
    if ((p.revents & POLLERR) || (hint & (UK_SOCKET_ERR | UK_SOCKET_HUP)))
        *mask |= UK_SOCKET_ERR | UK_SOCKET_HUP;
    else if ((p.revents & POLLHUP) || (hint & UK_SOCKET_RDHUP))
        *mask |= UK_SOCKET_IN | UK_SOCKET_RDHUP;
    return 0;
}

int socket_bind(struct host_socket *s, const struct uk_socket_address *a)
{
    union host_address addr;
    int len = native_address(&addr, s, a);
    if (s->stream && !s->bound) {
        BOOL enabled = TRUE;
        if (setsockopt(s->fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       (const char *)&enabled, sizeof(enabled)) == SOCKET_ERROR)
            goto failed;
    }
    if (bind(s->fd, &addr.sa, len) == SOCKET_ERROR)
        goto failed;
    s->bind_error = 0;
    s->bound = true;
    return 0;
failed:
    s->bind_error = WSAGetLastError();
    return socket_error_code(s->bind_error);
}

int socket_accept(SOCKET listener, SOCKET *out)
{
    SOCKET fd = accept(listener, NULL, NULL);
    if (fd == INVALID_SOCKET)
        return socket_last_error();
    /* Enforce the same guarantees as socket_open before publishing the
     * accepted endpoint, independently of inherited provider settings. */
    u_long enabled = 1;
    int rc = 0;
    if (!SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0))
        rc = GetLastError() == ERROR_ACCESS_DENIED ? -13 : -5;
    else if (ioctlsocket(fd, FIONBIO, &enabled) == SOCKET_ERROR)
        rc = socket_last_error();
    if (rc) {
        closesocket(fd);
        return rc;
    }
    *out = fd;
    return 0;
}

int socket_open(struct host_context *ctx, bool stream, bool ipv6, SOCKET *out)
{
    /* Each VM takes one Winsock reference on first use, under socket_lock. */
    if (!ctx->winsock) {
        WSADATA data;
        int rc = WSAStartup(MAKEWORD(2, 2), &data);
        if (rc)
            return socket_error_code(rc);
        if (data.wVersion != MAKEWORD(2, 2)) {
            WSACleanup();
            return -95;
        }
        ctx->winsock = true;
    }
    SOCKET fd = WSASocketW(ipv6 ? AF_INET6 : AF_INET, stream ? SOCK_STREAM : SOCK_DGRAM,
                           stream ? IPPROTO_TCP : IPPROTO_UDP, NULL, 0,
                           WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (fd == INVALID_SOCKET)
        return socket_last_error();
    u_long enabled = 1;
    int rc = ioctlsocket(fd, FIONBIO, &enabled) == SOCKET_ERROR ? socket_last_error() : 0;
    /* Windows defaults to IPv6-only. Request the guest's dual-stack
     * default before bind, and fail creation if the provider refuses. */
    DWORD v6only = 0;
    if (!rc && ipv6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY,
                                  (const char *)&v6only, sizeof(v6only)) == SOCKET_ERROR)
        rc = socket_last_error();
    /* Unconnected UDP must not report an ICMP error from an earlier send
     * to an unrelated peer on a future receive or peek. */
    if (!rc && !stream)
        rc = udp_report_reset(fd, FALSE);
    if (rc) {
        closesocket(fd);
        return rc;
    }
    *out = fd;
    return 0;
}

int socket_close(SOCKET fd)
{
    return closesocket(fd) == SOCKET_ERROR ? socket_last_error() : 0;
}

int socket_check(const struct host_socket *s)
{
    /* Winsock has no FIONBIO readback. Publication requires setter success. */
    int type, len = sizeof(type);
    DWORD flags;
    if (!GetHandleInformation((HANDLE)s->fd, &flags) || (flags & HANDLE_FLAG_INHERIT) ||
        getsockopt(s->fd, SOL_SOCKET, SO_TYPE, (char *)&type, &len) ||
        type != (s->stream ? SOCK_STREAM : SOCK_DGRAM))
        return -5;
    return 0;
}

void socket_cleanup(struct host_context *ctx)
{
    if (ctx->winsock)
        WSACleanup();
}
