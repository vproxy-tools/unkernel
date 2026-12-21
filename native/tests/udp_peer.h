/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* The peer uses OS sockets directly, independently of the Host library. */
#pragma once
#ifdef _WIN32
#include <winsock2.h>
#include <bcrypt.h>
typedef int peer_len_t;
typedef SOCKET peer_fd_t;
#else
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef socklen_t peer_len_t;
typedef int peer_fd_t;
#endif

static struct {
    peer_fd_t fd;
    struct sockaddr_in guest;
    char port[16];
    char data[4097];
} udp_peer;

static void udp_send_packet(int size)
{
    SOCK_CHECK(sendto(udp_peer.fd, udp_peer.data, size, 0, (void *)&udp_peer.guest,
                      sizeof(udp_peer.guest)) == size);
}

static void udp_prepare(long port)
{
    SOCK_CHECK(port > 0 && port <= 65535);
#ifdef _WIN32
    WSADATA wsa;
    SOCK_CHECK(!WSAStartup(MAKEWORD(2, 2), &wsa));
    SOCK_CHECK(!BCryptGenRandom(NULL, (PUCHAR)udp_peer.data, sizeof(udp_peer.data),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG));
#else
    FILE *rng = fopen("/dev/urandom", "rb");
    SOCK_CHECK(rng && fread(udp_peer.data, sizeof(udp_peer.data), 1, rng) == 1);
    SOCK_CHECK(!fclose(rng));
#endif
    udp_peer.fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
#ifdef _WIN32
    SOCK_CHECK(udp_peer.fd != INVALID_SOCKET);
#else
    SOCK_CHECK(udp_peer.fd >= 0 && udp_peer.fd < FD_SETSIZE);
#endif
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
#ifdef __APPLE__
    local.sin_len = sizeof(local);
#endif
    peer_len_t len = sizeof(local);
    SOCK_CHECK(!bind(udp_peer.fd, (void *)&local, len));
    SOCK_CHECK(!getsockname(udp_peer.fd, (void *)&local, &len) && local.sin_port);
    snprintf(udp_peer.port, sizeof(udp_peer.port), "%u\n", (unsigned)ntohs(local.sin_port));
    udp_peer.guest = local;
    udp_peer.guest.sin_port = htons((uint16_t)port);
}

static const char *udp_start(long port)
{
    udp_prepare(port);
    udp_send_packet(sizeof(udp_peer.data));
    return udp_peer.port;
}

static int udp_readable_on(peer_fd_t fd, int ms)
{
    fd_set fds;
    FD_ZERO(&fds);
#ifndef _WIN32
    SOCK_CHECK(fd >= 0 && fd < FD_SETSIZE);
#endif
    FD_SET(fd, &fds);
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
#ifdef _WIN32
    return select(0, &fds, NULL, NULL, &tv);
#else
    return select(fd + 1, &fds, NULL, NULL, &tv);
#endif
}

static int udp_readable(int ms)
{
    return udp_readable_on(udp_peer.fd, ms);
}

static void udp_receive_packet(int size)
{
    char buf[sizeof(udp_peer.data) + 1];
    struct sockaddr_in src;
    peer_len_t len = sizeof(src);
    SOCK_CHECK(udp_readable(3000) == 1);
    SOCK_CHECK(recvfrom(udp_peer.fd, buf, sizeof(buf), 0, (void *)&src, &len) == size);
    SOCK_CHECK(len == sizeof(src) && src.sin_family == AF_INET);
    SOCK_CHECK(src.sin_addr.s_addr == udp_peer.guest.sin_addr.s_addr &&
               src.sin_port == udp_peer.guest.sin_port);
    for (int j = 0; j < size; ++j)
        SOCK_CHECK((unsigned char)buf[j] == ((unsigned char)udp_peer.data[j] ^ 0x5a));
}

static void udp_close_peer(void)
{
    /* Includes the disabled send and all failed guest copies. */
    SOCK_CHECK(!udp_readable(30));
#ifdef _WIN32
    SOCK_CHECK(!closesocket(udp_peer.fd) && !WSACleanup());
#else
    SOCK_CHECK(!close(udp_peer.fd));
#endif
}

static void udp_finish(int denied)
{
    udp_close_peer();
    printf("HOST UDP peer port=%u %s\n", (unsigned)ntohs(udp_peer.guest.sin_port),
           denied ? "no packets" : "4097 random bytes and empty packet verified");
}
