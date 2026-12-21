/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Test driver for the connect and tcp probes, shared by desktop and iOS. */
#pragma once
#ifdef _WIN32
#define PEER_INVALID INVALID_SOCKET
#define PEER_CLOSE closesocket
#define PEER_SHUT_WR SD_SEND
#else
#define PEER_INVALID (-1)
#define PEER_CLOSE close
#define PEER_SHUT_WR SHUT_WR
#endif

/* Peer sockets and console parsing belong to the driver thread. Only
 * atomics and the immutable function pointers are shared with vCPUs. */
static struct {
    peer_fd_t listener, refused, fd, accepted[3];
    char ports[32];
    size_t offset;
    unsigned step, cpu;
    int total, baseline, failed;
    uk_atomic_i32_t hold, calls, deferred, blocked_send, blocked_recv;
    int32_t (*count)(void *, uint64_t);
} tcp;

static peer_fd_t tcp_bind(unsigned *port)
{
    peer_fd_t fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCK_CHECK(fd != PEER_INVALID);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
#ifdef __APPLE__
    addr.sin_len = sizeof(addr);
#endif
    peer_len_t len = sizeof(addr);
    int buffer = 32768;
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (void *)&buffer, sizeof(buffer)));
    SOCK_CHECK(!bind(fd, (void *)&addr, len) && !getsockname(fd, (void *)&addr, &len));
    *port = ntohs(addr.sin_port);
    return fd;
}

static peer_fd_t tcp_accept(unsigned expected)
{
    fd_set set;
    FD_ZERO(&set);
#ifndef _WIN32
    SOCK_CHECK(tcp.listener < FD_SETSIZE);
#endif
    FD_SET(tcp.listener, &set);
    struct timeval timeout = {5, 0};
#ifdef _WIN32
    SOCK_CHECK(select(0, &set, NULL, NULL, &timeout) == 1);
    DWORD limit = 5000;
#else
    SOCK_CHECK(select(tcp.listener + 1, &set, NULL, NULL, &timeout) == 1);
    struct timeval limit = {5, 0};
#endif
    struct sockaddr_in src;
    peer_len_t len = sizeof(src);
    peer_fd_t fd = accept(tcp.listener, (void *)&src, &len);
    SOCK_CHECK(fd != PEER_INVALID && len == sizeof(src));
    SOCK_CHECK(src.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    SOCK_CHECK(!expected || expected == ntohs(src.sin_port));
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (void *)&limit, sizeof(limit)));
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (void *)&limit, sizeof(limit)));
#ifdef __APPLE__
    int enabled = 1;
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)));
#endif
    return fd;
}

/* These peer exchanges run outside uk_resume with finite OS timeouts. */
static void tcp_write(const char *data, int size)
{
    int flags = 0;
#ifdef __linux__
    flags = MSG_NOSIGNAL;
#endif
    while (size) {
        int n = (int)send(tcp.fd, data, size, flags);
        SOCK_CHECK(n > 0);
        data += n;
        size -= n;
    }
}

static void tcp_expect(const char *data, int size)
{
    char buf[16384];
    while (size) {
        int want = size > (int)sizeof(buf) ? (int)sizeof(buf) : size;
        int n = (int)recv(tcp.fd, buf, want, 0);
        SOCK_CHECK(n > 0);
        if (data) {
            SOCK_CHECK(!memcmp(buf, data, (size_t)n));
            data += n;
        } else {
            for (int i = 0; i < n; ++i)
                SOCK_CHECK(buf[i] == 'w');
        }
        size -= n;
    }
}

static int64_t tcp_connect_call(void *ctx, uk_syscall_req_t *req)
{
    int hold = uk_a_load_i32(&tcp.hold);
    int64_t rc = sockets.host.socket->connect(ctx, req);
    SOCK_CHECK(tcp.count(ctx, req->token) == 1);
    if (hold) {
        int attempt = uk_a_inc_i32(&tcp.calls);
        SOCK_CHECK(!rc || rc == -115 || rc == -114);
        /* Keep the real result queued until the guest has demonstrated
         * the signal, timeout or same-CPU progress being measured. */
        req->result.socket = (struct uk_socket_result){0};
        if (attempt == 2)
            sockets.driver->notify(sockets.driver->user_data);
        return attempt == 1 ? -115 : -114;
    }
    return rc;
}

static int64_t tcp_data_call(void *ctx, uk_syscall_req_t *req)
{
    int sending = req->op == UK_HOST_SOCKET_OP_SEND;
    uk_syscall_fn fn = sending ? sockets.host.socket->send : sockets.host.socket->recv;
    int64_t rc = fn(ctx, req);
    if (rc == -11 && ((sending && req->len == 1) || (!sending && req->len > 1))) {
        if (uk_a_inc_i32(sending ? &tcp.blocked_send : &tcp.blocked_recv) == 1)
            sockets.driver->notify(sockets.driver->user_data);
    }
    return rc;
}

static void tcp_hold(int id)
{
    uk_a_xchg_i32(&tcp.calls, 0);
    uk_a_xchg_i32(&tcp.deferred, 0);
    uk_a_xchg_i32(&tcp.hold, id);
}

static void tcp_release(void)
{
    SOCK_CHECK(uk_a_load_i32(&tcp.calls) && uk_a_load_i32(&tcp.deferred));
    uk_a_xchg_i32(&tcp.hold, 0);
    kwsock_forward();
}

static const char *tcp_marker(const char *log, const char *marker)
{
    const char *p = strstr(log + tcp.offset, marker);
    const char *end = p ? strchr(p, '\n') : NULL;
    if (!end)
        return NULL;
    tcp.offset = (size_t)(end + 1 - log);
    return p + strlen(marker);
}

static const char *connect_ack(const char *log)
{
    unsigned i = tcp.step;
    const char *p;
    if (i > 4)
        return NULL;
    if (!uk_a_load_i32(&tcp.hold)) {
        p = tcp_marker(log, "kwsock hold ");
        if (!p)
            return NULL;
        SOCK_CHECK(strtoul(p, NULL, 10) == i);
        tcp_hold((int)i);
        return "ok\n";
    }
    if (!uk_a_load_i32(&tcp.deferred))
        return NULL;
    if (i == 2) {
        if (uk_a_load_i32(&tcp.calls) < 2 || !tcp_marker(log, "kwsock restart"))
            return NULL;
    } else if (i == 4 && !tcp.failed) {
        if (!tcp_marker(log, "kwsock failed 4"))
            return NULL;
        tcp.failed = 1;
        return "ok\n";
    } else {
        p = tcp_marker(log, "kwsock release ");
        if (!p)
            return NULL;
        SOCK_CHECK(strtoul(p, NULL, 10) == i);
    }
    if (i < 4)
        tcp.accepted[i - 1] = tcp_accept(0);
    tcp_release();
    tcp.step++;
    return i == 2 ? NULL : "ok\n";
}

static const char *tcp_ack(const char *log)
{
    const char *p;
    if (!tcp.step) {
        if (!tcp_marker(log, "kwsock tcp-ports"))
            return NULL;
#ifdef _WIN32
        WSADATA data;
        SOCK_CHECK(!WSAStartup(MAKEWORD(2, 2), &data));
#endif
        unsigned port, unused;
        tcp.listener = tcp_bind(&port);
        tcp.refused = tcp_bind(&unused);
#ifdef __APPLE__
        /* Darwin silently drops SYNs to a bound, non-listening socket.
         * A closed loopback port sends the RST needed for this probe. */
        SOCK_CHECK(!PEER_CLOSE(tcp.refused));
        tcp.refused = PEER_INVALID;
#endif
        SOCK_CHECK(!listen(tcp.listener, 8));
        snprintf(tcp.ports, sizeof(tcp.ports), "%u %u\n", port, unused);
        tcp.step++;
        return tcp.ports;
    }
    if (sockets.connect)
        return connect_ack(log);
    switch (tcp.step) {
    case 1:
        if (!(p = tcp_marker(log, "kwsock joining ")))
            return NULL;
        SOCK_CHECK(strtoul(p, NULL, 10) == tcp.cpu);
        uk_a_xchg_i32(&tcp.blocked_recv, 0);
        tcp_hold(5);
        break;
    case 2:
        if (!uk_a_load_i32(&tcp.deferred) || !(p = tcp_marker(log, "kwsock progress ")))
            return NULL;
        SOCK_CHECK(strtoul(p, NULL, 10) == tcp.cpu);
        tcp_release();
        tcp.step++;
        return NULL;
    case 3:
        if (!(p = tcp_marker(log, "kwsock accepted ")))
            return NULL;
        tcp.fd = tcp_accept((unsigned)strtoul(p, NULL, 10));
        break;
    case 4:
        if (!(p = tcp_marker(log, "kwsock mix ")))
            return NULL;
        udp_start(strtol(p, NULL, 10));
        tcp_write("first", 5);
        break;
    case 5: {
        if (!uk_a_load_i32(&tcp.blocked_recv) || !(p = tcp_marker(log, "kwsock duplex ")))
            return NULL;
        SOCK_CHECK(strtoul(p, NULL, 10) == tcp.cpu);
        tcp_expect("ping", 4);
        char tail[32775];
        for (size_t i = 0; i < sizeof(tail); ++i)
            tail[i] = (char)i;
        tcp_write(tail, sizeof(tail));
        SOCK_CHECK(!shutdown(tcp.fd, PEER_SHUT_WR));
        tcp.step++;
        return NULL;
    }
    case 6:
        if (!(p = tcp_marker(log, "kwsock pressure ")))
            return NULL;
        tcp.total = (int)strtol(p, NULL, 10);
        SOCK_CHECK(tcp.total > 0 && tcp.total < 32 * 1024 * 1024);
        /* Discard EAGAIN from the guest's final one-byte pressure probe. */
        uk_a_xchg_i32(&tcp.blocked_send, 0);
        tcp.baseline = uk_a_load_i32(&sockets.irqs);
        break;
    case 7:
        if (!uk_a_load_i32(&tcp.blocked_send)) {
            /* Only retry a completed, unblocked write. Never drain the
             * peer until the guest demonstrates actual backpressure. */
            if (!(p = tcp_marker(log, "kwsock sent ")))
                return NULL;
            SOCK_CHECK(strtoul(p, NULL, 10) == tcp.cpu);
            tcp.step = 6;
            return "retry\n";
        }
        if (!(p = tcp_marker(log, "kwsock writer ")))
            return NULL;
        SOCK_CHECK(strtoul(p, NULL, 10) == tcp.cpu);
        SOCK_CHECK(uk_a_load_i32(&sockets.irqs) == tcp.baseline);
        tcp_expect(NULL, tcp.total);
        tcp.step++;
        return NULL;
    case 8:
        if (!(p = tcp_marker(log, "kwsock sent ")))
            return NULL;
        SOCK_CHECK(strtoul(p, NULL, 10) == tcp.cpu);
        break;
    case 9: {
        if (!(p = tcp_marker(log, "kwsock finish ")))
            return NULL;
        SOCK_CHECK(strtoul(p, NULL, 10) == tcp.cpu);
        tcp_expect("w!", 2);
        char byte;
        SOCK_CHECK(!recv(tcp.fd, &byte, 1, 0));
        SOCK_CHECK(!PEER_CLOSE(tcp.fd));
        udp_finish(1);
        printf("HOST TCP cpu=%u reverse=%d tail=32775\n", tcp.cpu, tcp.total);
        tcp.cpu++;
        tcp.step = 1;
        return "ok\n";
    }
    default:
        SOCK_CHECK(0);
    }
    tcp.step++;
    return "ok\n";
}

static void tcp_finish(uint32_t cpus)
{
    if (sockets.connect) {
        SOCK_CHECK(tcp.step == 5 && tcp.failed);
        for (unsigned i = 0; i < 3; ++i)
            SOCK_CHECK(!PEER_CLOSE(tcp.accepted[i]));
    } else {
        SOCK_CHECK(tcp.cpu == (cpus > 1 ? 2U : 1U) && tcp.step == 1);
    }
    SOCK_CHECK(!PEER_CLOSE(tcp.listener));
    if (tcp.refused != PEER_INVALID)
        SOCK_CHECK(!PEER_CLOSE(tcp.refused));
#ifdef _WIN32
    SOCK_CHECK(!WSACleanup());
#endif
}
