/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Run the same Linux socket option checks with kwemu and a native ELF. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s (errno %d)\n", __FILE__, __LINE__, #expr, errno); \
    return 1; \
} } while (0)

static int option(int fd, int name)
{
    int n = -1;
    socklen_t len = sizeof(n);
    return !getsockopt(fd, SOL_SOCKET, name, &n, &len) && len == sizeof(n) ? n : -1;
}

#define KW_SOCKET_OPTIONS_ONLY
#include "../../../guest/src/test/kwsock_options.h"

static int datagram(int family)
{
    int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int one = 1, zero = 0, value = -1;
    socklen_t len = sizeof(value);
    CHECK(fd >= 0);
    CHECK(option(fd, SO_TYPE) == SOCK_DGRAM && option(fd, SO_DOMAIN) == family);
    CHECK(option(fd, SO_PROTOCOL) == IPPROTO_UDP && option(fd, SO_ACCEPTCONN) == 0);
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one)));
    CHECK(option(fd, SO_BROADCAST) == 1);
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &zero, sizeof(zero)));
    CHECK(option(fd, SO_BROADCAST) == 0);
    CHECK(setsockopt(fd, SOL_SOCKET, SO_ERROR, &one, sizeof(one)) == -1 && errno == ENOPROTOOPT);
    CHECK(option(fd, SO_ERROR) == 0);
    int level = family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6;
    int recverr = family == AF_INET ? IP_RECVERR : IPV6_RECVERR;
    CHECK(!setsockopt(fd, level, recverr, &one, sizeof(one)));
    CHECK(!getsockopt(fd, level, recverr, &value, &len) && !value && len == sizeof(value));
    CHECK(!setsockopt(fd, IPPROTO_UDP, 104 /* UDP_GRO */, &one, sizeof(one)));
    CHECK(!getsockopt(fd, IPPROTO_UDP, 104, &value, &len) && value == 0);
    if (family == AF_INET6) {
        CHECK(!setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)));
        CHECK(!getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &value, &len) && value == 1);
    }
    const int timeout[] = {20, 21, 66, 67}; /* SO_{RCV,SND}TIMEO_{OLD,NEW} */
    for (size_t i = 0; i < sizeof(timeout) / sizeof(timeout[0]); i++) {
        struct timeval t = {2, 0}, got = {0};
        len = sizeof(got);
        CHECK(!setsockopt(fd, SOL_SOCKET, timeout[i], &t, sizeof(t)));
        CHECK(!getsockopt(fd, SOL_SOCKET, timeout[i], &got, &len));
        CHECK(len == sizeof(got) && got.tv_sec == 2 && !got.tv_usec);
    }
    CHECK(!close(fd));
    return 0;
}

int main(void)
{
    int net = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
    CHECK(net >= 0 && !setns(net, CLONE_NEWNET) && !close(net));
    CHECK(getenv("KW_TEST_LINUX_HOST"));
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0 && !socket_options(fd, 0) && !close(fd));
    CHECK(!datagram(AF_INET) && !datagram(AF_INET6));
    CHECK(puts("PASS-OPTIONS") >= 0);
    return 0;
}
