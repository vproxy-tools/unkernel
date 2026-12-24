/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno %d)\n", __FILE__, __LINE__, #x, errno); \
    _Exit(91); \
} } while (0)

enum { READ, POLL, SELECT, EPOLL, WRITE, COUNT };
static int sockets[COUNT], ep;
static char label, block[65536];
static const unsigned long long tag = 0xdedacafe12345678ULL;

static void *waiter(void *ptr)
{
    int *p = ptr, fd = *p, index = p - sockets;
    if (index == POLL) {
        struct pollfd pollfd = {fd, POLLIN, 0};
        CHECK(ppoll(&pollfd, 1, NULL, NULL) == 1 && pollfd.revents == POLLIN);
    } else if (index == SELECT) {
        fd_set readset;
        FD_ZERO(&readset);
        FD_SET(fd, &readset);
        CHECK(pselect(fd + 1, &readset, NULL, NULL, NULL, NULL) == 1 && FD_ISSET(fd, &readset));
    } else if (index == EPOLL) {
        struct epoll_event ev;
        CHECK(epoll_wait(ep, &ev, 1, -1) == 1 && ev.data.u64 == tag && ev.events == EPOLLIN);
    } else if (index == WRITE) {
        /* The peer holds a small receive window closed until all the other
         * threads have been released. Allow short writes under pressure. */
        for (int i = 0; i < 32; i++) {
            for (size_t n = 0; n < sizeof(block);) {
                ssize_t sent = send(fd, block + n, sizeof(block) - n, MSG_NOSIGNAL);
                CHECK(sent > 0);
                n += sent;
            }
        }
        CHECK(!shutdown(fd, SHUT_WR));
        return NULL;
    }
    char reply;
    CHECK(read(fd, &reply, 1) == 1 && reply == label + index);
    CHECK(write(fd, &reply, 1) == 1);
    return NULL;
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    label = argv[1][0];
    memset(block, label, sizeof(block));
    int net = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
    CHECK(net >= 0 && !setns(net, CLONE_NEWNET) && !close(net));
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[2])),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    pthread_t threads[COUNT];
    ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    for (int i = 0; i < COUNT; i++) {
        int fd = sockets[i] = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0 && fd < FD_SETSIZE);
        int size = 8192;
        if (i == WRITE)
            CHECK(!setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
        CHECK(!connect(fd, (void *)&addr, sizeof(addr)));
        if (i == EPOLL) {
            struct epoll_event ev = {.events = EPOLLIN | EPOLLET, .data.u64 = tag};
            CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
        }
        char id[] = {label, (char)i};
        CHECK(write(fd, id, sizeof(id)) == sizeof(id));
        CHECK(!pthread_create(&threads[i], NULL, waiter, &sockets[i]));
    }
    /* The controller keeps all workers blocked until it sees this file. */
    CHECK(!poll(NULL, 0, 30));
    int file = open("/work/progress", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(file >= 0 && write(file, block, sizeof(block)) == sizeof(block) && !close(file));
    for (int i = 0; i < COUNT; i++) {
        CHECK(!pthread_join(threads[i], NULL));
        CHECK(!close(sockets[i]));
    }
    CHECK(!close(ep));
    puts("PASS-WAIT-LIFETIME");
    return 0;
}
