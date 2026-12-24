/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Local resolver and HTTP origin for the guest libc and application probes. */
#pragma once
#include <errno.h>

static struct {
    peer_fd_t udp, listener, http;
    struct sockaddr_in addr;
    unsigned web_port;
    uk_thread_t thread;
    uk_atomic_i32_t stop;
    unsigned udp_a[3], tcp_a[3], aaaa, gets;
} dns_peer;

static unsigned dns_port(void)
{
    return ntohs(dns_peer.addr.sin_port);
}

static unsigned http_port(void)
{
    return dns_peer.web_port;
}

/* Preserve the ID and original question, including letter case. Ignore
 * unrelated loopback traffic and strip any trailing EDNS records. */
static int dns_answer(unsigned char *p, int n, int stream)
{
    static const char *const names[] = {
        "\006alpine\004test", "\006debian\004test", "\003app\004test"
    };
    static const unsigned char answer[] = {
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1
    };
    if (n < 12 || (p[2] & 0xf8) || p[4] || p[5] != 1)
        return 0;
    for (unsigned i = 0; i < 3; ++i) {
        int end = 12 + (int)strlen(names[i]) + 1;
        if (n < end + 4)
            continue;
        int j;
        for (j = 12; j < end; ++j) {
            int c = p[j];
            if (c >= 'A' && c <= 'Z')
                c += 'a' - 'A';
            if (c != names[i][j - 12])
                break;
        }
        if (j != end)
            continue;
        int type = p[end + 1];
        if (p[end] || (type != 1 && type != 28) || p[end + 2] || p[end + 3] != 1)
            return 0;
        int truncated = !stream && i == 2; /* Only wget must retry over TCP. */
        p[2] = (unsigned char)(0x80 | (p[2] & 1) | (truncated ? 2 : 0));
        p[3] = 0x80;
        memset(p + 6, 0, 6);
        if (type == 28) {
            dns_peer.aaaa++;
            return end + 4;
        }
        if (stream)
            dns_peer.tcp_a[i]++;
        else
            dns_peer.udp_a[i]++;
        if (truncated)
            return end + 4;
        p[7] = 1;
        memcpy(p + end + 4, answer, sizeof(answer));
        return end + 4 + (int)sizeof(answer);
    }
    return 0;
}

static void dns_datagram(void)
{
    unsigned char buf[4096];
    struct sockaddr_in src;
    peer_len_t len = sizeof(src);
    int n = (int)recvfrom(dns_peer.udp, (char *)buf, sizeof(buf), 0, (void *)&src, &len);
    SOCK_CHECK(n >= 0 && len == sizeof(src));
    if (src.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
        return;
    n = dns_answer(buf, n, 0);
    if (n)
        SOCK_CHECK(sendto(dns_peer.udp, (char *)buf, n, 0, (void *)&src, len) == n);
}

static void dns_write(peer_fd_t fd, const char *data, int size)
{
    int flags = 0;
#ifdef __linux__
    flags = MSG_NOSIGNAL;
#endif
    while (size) {
        int n = (int)send(fd, data, size, flags);
        SOCK_CHECK(n > 0);
        data += n;
        size -= n;
    }
}

struct dns_client {
    peer_fd_t fd;
    int http, used;
    unsigned char buf[4096];
};

/* Read at most one frame per turn. This handles partial length prefixes,
 * pipelined A/AAAA requests and parallel connections without blocking one
 * resolver on another's idle TCP session. */
static int dns_read(struct dns_client *c)
{
    int want = (int)sizeof(c->buf) - 1;
    if (!c->http) {
        want = 2;
        if (c->used >= 2)
            want += c->buf[0] * 256 + c->buf[1];
    }
    SOCK_CHECK(want > c->used && want < (int)sizeof(c->buf));
    int n = (int)recv(c->fd, (char *)c->buf + c->used, want - c->used, 0);
    SOCK_CHECK(n >= 0);
    if (!n)
        return 0;
    c->used += n;
    if (c->http) {
        c->buf[c->used] = 0;
        if (!strstr((char *)c->buf, "\r\n\r\n"))
            return 1;
        SOCK_CHECK(!strncmp((char *)c->buf, "GET /ok HTTP/1.", 15));
        static const char response[] =
            "HTTP/1.0 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nkw-ok-42";
        dns_write(c->fd, response, sizeof(response) - 1);
        dns_peer.gets++;
        return 0;
    }
    if (c->used == want && want > 2) {
        int size = dns_answer(c->buf + 2, want - 2, 1);
        if (size) {
            c->buf[0] = (unsigned char)(size >> 8);
            c->buf[1] = (unsigned char)size;
            dns_write(c->fd, (char *)c->buf, size + 2);
        }
        c->used = 0;
    }
    return 1;
}

static peer_fd_t dns_accept(peer_fd_t listener)
{
    struct sockaddr_in src;
    peer_len_t len = sizeof(src);
    peer_fd_t fd = accept(listener, (void *)&src, &len);
    SOCK_CHECK(fd != PEER_INVALID && len == sizeof(src));
    SOCK_CHECK(src.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
#ifdef _WIN32
    DWORD limit = 30000;
#else
    struct timeval limit = {30, 0};
#endif
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (void *)&limit, sizeof(limit)));
#ifdef __APPLE__
    int on = 1;
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)));
#endif
    return fd;
}

#ifdef _WIN32
static DWORD WINAPI dns_serve(void *opaque)
#else
static void *dns_serve(void *opaque)
#endif
{
    (void)opaque;
    struct dns_client clients[8];
    unsigned count = 0;
    peer_fd_t fds[] = {dns_peer.udp, dns_peer.listener, dns_peer.http};
    while (!uk_a_load_i32(&dns_peer.stop)) {
        fd_set reads;
        FD_ZERO(&reads);
        int nfds = 0;
        for (unsigned i = 0; i < 3 + count; ++i) {
            peer_fd_t fd = i < 3 ? fds[i] : clients[i - 3].fd;
#ifndef _WIN32
            SOCK_CHECK(fd >= 0 && fd < FD_SETSIZE);
            if (nfds <= fd)
                nfds = fd + 1;
#endif
            FD_SET(fd, &reads);
        }
        struct timeval timeout = {30, 0};
        int n = select(nfds, &reads, NULL, NULL, &timeout);
#ifndef _WIN32
        if (n < 0 && errno == EINTR)
            continue;
#endif
        SOCK_CHECK(n > 0);
        if (uk_a_load_i32(&dns_peer.stop))
            break;
        if (FD_ISSET(fds[0], &reads))
            dns_datagram();
        for (unsigned i = count; i-- > 0;) {
            if (FD_ISSET(clients[i].fd, &reads) && !dns_read(&clients[i])) {
                SOCK_CHECK(!PEER_CLOSE(clients[i].fd));
                --count;
                if (i != count)
                    clients[i] = clients[count];
            }
        }
        for (unsigned i = 1; i <= 2; ++i) {
            if (FD_ISSET(fds[i], &reads)) {
                SOCK_CHECK(count < sizeof(clients) / sizeof(clients[0]));
                clients[count++] = (struct dns_client){.fd = dns_accept(fds[i]), .http = i == 2};
            }
        }
    }
    while (count)
        SOCK_CHECK(!PEER_CLOSE(clients[--count].fd));
    return 0;
}

static peer_fd_t dns_bind(int type, struct sockaddr_in *addr)
{
    peer_fd_t fd = socket(AF_INET, type, 0);
    SOCK_CHECK(fd != PEER_INVALID);
#ifdef _WIN32
    int on = 1;
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (void *)&on, sizeof(on)));
#endif
    peer_len_t len = sizeof(*addr);
    if (bind(fd, (void *)addr, len)) {
#ifdef _WIN32
        int error = WSAGetLastError();
        SOCK_CHECK(error == WSAEACCES || error == WSAEADDRINUSE);
#else
        SOCK_CHECK(errno == EACCES || errno == EPERM || errno == EADDRINUSE);
#endif
        SOCK_CHECK(!PEER_CLOSE(fd));
        return PEER_INVALID;
    }
    SOCK_CHECK(!getsockname(fd, (void *)addr, &len) && addr->sin_port);
    if (type == SOCK_STREAM)
        SOCK_CHECK(!listen(fd, 8));
    return fd;
}

static void dns_start(uint32_t loopback)
{
    memset(&dns_peer, 0, sizeof(dns_peer));
#ifdef _WIN32
    WSADATA data;
    SOCK_CHECK(!WSAStartup(MAKEWORD(2, 2), &data));
#endif
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(loopback)};
#ifdef __APPLE__
    addr.sin_len = sizeof(addr);
#endif
    for (int attempt = 0;; ++attempt) {
        SOCK_CHECK(attempt < 32);
        addr.sin_port = attempt ? 0 : htons(53);
        dns_peer.listener = dns_bind(SOCK_STREAM, &addr);
        if (dns_peer.listener == PEER_INVALID)
            continue;
        dns_peer.udp = dns_bind(SOCK_DGRAM, &addr);
        if (dns_peer.udp != PEER_INVALID)
            break;
        SOCK_CHECK(!PEER_CLOSE(dns_peer.listener));
    }
    dns_peer.addr = addr;
    /* The HTTP origin must bind the A record returned by dns_answer(). */
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    dns_peer.http = dns_bind(SOCK_STREAM, &addr);
    SOCK_CHECK(dns_peer.http != PEER_INVALID);
    dns_peer.web_port = ntohs(addr.sin_port);
#ifdef _WIN32
    dns_peer.thread = CreateThread(NULL, 0, dns_serve, NULL, 0, NULL);
    SOCK_CHECK(dns_peer.thread);
#else
    SOCK_CHECK(!pthread_create(&dns_peer.thread, NULL, dns_serve, NULL));
#endif
}

static void dns_finish(void)
{
    uk_a_xchg_i32(&dns_peer.stop, 1);
    /* Wake the blocking select on our own bound loopback datagram socket. */
    SOCK_CHECK(sendto(dns_peer.udp, "", 1, 0, (void *)&dns_peer.addr, sizeof(dns_peer.addr)) == 1);
#ifdef _WIN32
    SOCK_CHECK(WaitForSingleObject(dns_peer.thread, 30000) == WAIT_OBJECT_0);
    SOCK_CHECK(CloseHandle(dns_peer.thread));
#else
    SOCK_CHECK(!pthread_join(dns_peer.thread, NULL));
#endif
    SOCK_CHECK(!PEER_CLOSE(dns_peer.http));
    SOCK_CHECK(!PEER_CLOSE(dns_peer.udp));
    SOCK_CHECK(!PEER_CLOSE(dns_peer.listener));
#ifdef _WIN32
    SOCK_CHECK(!WSACleanup());
#endif
    printf("HOST DNS port=%u alpine_udp=%u debian_udp=%u debian_tcp=%u "
           "app_tc=%u app_tcp=%u aaaa=%u http=%u\n", dns_port(), dns_peer.udp_a[0],
           dns_peer.udp_a[1], dns_peer.tcp_a[1], dns_peer.udp_a[2], dns_peer.tcp_a[2],
           dns_peer.aaaa, dns_peer.gets);
    SOCK_CHECK(dns_peer.udp_a[0] && !dns_peer.tcp_a[0]);
    SOCK_CHECK(dns_peer.udp_a[1] && dns_peer.tcp_a[1]);
    SOCK_CHECK(dns_peer.udp_a[2] && dns_peer.tcp_a[2] && dns_peer.aaaa && dns_peer.gets == 1);
}
