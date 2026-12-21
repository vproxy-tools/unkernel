/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static struct {
    peer_fd_t other;
    char ports[64];
} datagram;

static peer_fd_t datagram_bind(unsigned *port)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
#ifdef __APPLE__
    addr.sin_len = sizeof(addr);
#endif
    peer_fd_t fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    peer_len_t len = sizeof(addr);
    SOCK_CHECK(fd != PEER_INVALID);
    SOCK_CHECK(!bind(fd, (void *)&addr, len) && !getsockname(fd, (void *)&addr, &len));
    *port = ntohs(addr.sin_port);
    return fd;
}

static void datagram_expect(peer_fd_t fd, long port, char id)
{
    struct sockaddr_in src;
    peer_len_t len = sizeof(src);
    char data[2];
    SOCK_CHECK(udp_readable_on(fd, 3000) == 1);
    SOCK_CHECK(recvfrom(fd, data, sizeof(data), 0, (void *)&src, &len) == 1);
    SOCK_CHECK(src.sin_family == AF_INET && ntohs(src.sin_port) == port && data[0] == id);
    SOCK_CHECK(src.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    if (id != 'b') {
        data[1] = '!';
        SOCK_CHECK(sendto(fd, data, sizeof(data), 0, (void *)&src, len) == sizeof(data));
    }
}

static const char *datagram_ack(const char *log)
{
    if (sockets.stage == 5)
        return NULL;
    const char *p = tcp_marker(log, sockets.stage ? "kwsock datagram " : "kwsock datagram-ports ");
    if (!p)
        return NULL;
    long port = strtol(p, NULL, 10);
    SOCK_CHECK(port > 0 && port <= 65535);
    if (!sockets.stage++) {
        unsigned other, unused;
        udp_prepare(port);
        datagram.other = datagram_bind(&other);
        peer_fd_t closed = datagram_bind(&unused);
        SOCK_CHECK(!PEER_CLOSE(closed));
#ifdef __APPLE__
        int alternate = 0; /* Darwin rejects a second destination with EISCONN. */
#else
        int alternate = 1;
#endif
        snprintf(datagram.ports, sizeof(datagram.ports), "%u %u %u %d\n",
                 (unsigned)strtoul(udp_peer.port, NULL, 10), other, unused, alternate);
        return datagram.ports;
    }
    SOCK_CHECK(sockets.stage <= 5);
#ifndef __APPLE__
    if (sockets.stage == 3)
        datagram_expect(datagram.other, port, 'b');
#endif
    datagram_expect(sockets.stage < 4 ? udp_peer.fd : datagram.other, port, "acde"[sockets.stage - 2]);
    if (sockets.stage == 5) {
        SOCK_CHECK(!PEER_CLOSE(datagram.other));
        udp_close_peer();
    }
    return "ok\n";
}
