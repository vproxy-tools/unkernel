/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno %d)\n", __FILE__, __LINE__, #x, errno); \
    return 1; \
} } while (0)

static int initial, worknet;

static int enter_guestnet(void)
{
    return setns(initial, 0);
}

static int enter_hostnet(void)
{
    return setns(worknet, CLONE_NEWNET);
}

static int server_bind(int fd, struct sockaddr_in *addr)
{
    socklen_t len = sizeof(*addr);
    unsigned short port = addr->sin_port;
    CHECK(!bind(fd, (void *)addr, len));
    CHECK(!getsockname(fd, (void *)addr, &len) && len == sizeof(*addr));
    CHECK(addr->sin_port && (!port || port == addr->sin_port));
    return 0;
}

static int timeout_ms(int fd, int opt, int ms)
{
    struct timeval t = {.tv_sec = ms / 1000, .tv_usec = ms % 1000 * 1000};
    return setsockopt(fd, SOL_SOCKET, opt, &t, sizeof(t));
}

#include "../../../guest/src/test/kwsock_interfaces.h"

int main(void)
{
    initial = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
    worknet = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
    CHECK(initial >= 0 && worknet >= 0 && !enter_hostnet());
    struct addrinfo hints = {.ai_family = AF_INET, .ai_flags = AI_ADDRCONFIG | AI_NUMERICHOST};
    struct addrinfo *result = NULL;
    /* glibc excludes the only device (loopback) from AI_ADDRCONFIG. */
    CHECK(getaddrinfo("127.0.0.1", NULL, &hints, &result) == EAI_NONAME);
    CHECK(!interfaces_probe(AF_NETLINK));
    CHECK(!enter_hostnet() && !getaddrinfo("127.0.0.1", NULL, &hints, &result));
    freeaddrinfo(result);
    CHECK(!close(initial) && !close(worknet));
    puts("PASS-INTERFACES");
    return 0;
}
