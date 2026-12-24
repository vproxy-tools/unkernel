/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "socket-signals.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static _Thread_local volatile sig_atomic_t caught;
static atomic_int ready, delivered;
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal handler needs lock-free stores");

static void handler(int sig)
{
    caught = sig;
    if (sig == SIGUSR1)
        atomic_store(&delivered, 1);
}

static long milliseconds(void)
{
    struct timespec now;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &now));
    return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void delay(long ms)
{
    struct timespec pause = {.tv_nsec = ms * 1000000};
    CHECK(!clock_nanosleep(CLOCK_MONOTONIC, 0, &pause, NULL));
}

static void await(atomic_int *flag)
{
    long start = milliseconds();
    while (!atomic_load(flag)) {
        CHECK(milliseconds() - start < 5000);
        delay(1);
    }
}

static int next_fd(int fd)
{
    int copy = dup(fd);
    CHECK(copy >= 0 && !close(copy));
    return copy;
}

struct request {
    int type, server, client, restart, next;
    struct sockaddr_in addr;
};

static void *receiver(void *arg)
{
    struct request *req = arg;
    struct sockaddr_in peer = {0};
    socklen_t len = sizeof(peer);
    char buf[4] = {0};
    CHECK(!caught);
    atomic_store(&ready, 1);
    int result = req->type == SOCK_STREAM
        ? accept4(req->server, (void *)&peer, &len, SOCK_CLOEXEC)
        : recvfrom(req->server, buf, sizeof(buf), 0, (void *)&peer, &len);
    if (!req->restart) {
        CHECK(result == -1 && errno == EINTR && caught == SIGUSR1);
        CHECK(len == sizeof(peer) && !peer.sin_family && !buf[0]);
        return NULL;
    }
    CHECK(caught == SIGUSR1 && result >= 0);
    CHECK(len == sizeof(peer) && peer.sin_family == AF_INET);
    CHECK(peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    struct sockaddr_in local;
    CHECK(!getsockname(req->client, (void *)&local, &len));
    CHECK(peer.sin_port && peer.sin_port == local.sin_port);
    if (req->type == SOCK_STREAM) {
        CHECK(result == req->next && fcntl(result, F_GETFD) == FD_CLOEXEC);
        CHECK(!shutdown(result, SHUT_WR));
        caught = 0;
        FAILS(send(result, "x", 1, MSG_NOSIGNAL), EPIPE);
        CHECK(!caught);
        FAILS(send(result, "x", 1, 0), EPIPE);
        CHECK(caught == SIGPIPE && !close(result));
    } else {
        CHECK(result == 4 && !memcmp(buf, "ping", 4));
    }
    return NULL;
}

static void interrupt(struct request *req, int restart)
{
    struct sigaction act = {.sa_handler = handler, .sa_flags = restart ? SA_RESTART : 0};
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGUSR1, &act, NULL));
    req->restart = restart;
    ready = delivered = 0;
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, receiver, req));
    await(&ready);
    delay(60);
    /* Linux reserves the accept FD before sleeping. Check that the same
     * number is released on EINTR and eventually reused on restart. */
    if (req->type == SOCK_STREAM)
        CHECK(next_fd(req->server) == req->next + 1);
    CHECK(!pthread_kill(thread, SIGUSR1));
    await(&delivered);
    if (restart) {
        if (req->type == SOCK_STREAM)
            CHECK(!connect(req->client, (void *)&req->addr, sizeof(req->addr)));
        else
            CHECK(sendto(req->client, "ping", 4, 0, (void *)&req->addr, sizeof(req->addr)) == 4);
    }
    CHECK(!pthread_join(thread, NULL) && !caught);
    CHECK(next_fd(req->server) == req->next);
}

static void bad_address(struct request *req)
{
    for (int bad_len = 0; bad_len < 2; ++bad_len) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd == req->next && !connect(fd, (void *)&req->addr, sizeof(req->addr)));
        struct sockaddr_in peer;
        socklen_t len = sizeof(peer);
        if (bad_len)
            FAILS(accept4(req->server, (void *)&peer, (void *)-1, SOCK_CLOEXEC), EFAULT);
        else
            FAILS(accept(req->server, (void *)-1, &len), EFAULT);
        CHECK(next_fd(req->server) == req->next + 1);
        CHECK(!close(fd));
    }
}

static void timeout_wait(struct request *req)
{
    struct timeval timeout = {.tv_usec = 100000};
    CHECK(!setsockopt(req->server, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    long start = milliseconds();
    char byte;
    if (req->type == SOCK_STREAM)
        FAILS(accept4(req->server, NULL, NULL, SOCK_CLOEXEC), EAGAIN);
    else
        FAILS(recvfrom(req->server, &byte, 1, 0, NULL, NULL), EAGAIN);
    long elapsed = milliseconds() - start;
    CHECK(elapsed >= 80 && elapsed < 5000);
    CHECK(next_fd(req->server) == req->next);
}

static void exercise(int type)
{
    struct request req = {.type = type,
                          .addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}};
    req.server = socket(AF_INET, type, 0);
    req.client = socket(AF_INET, type, 0);
    CHECK(req.server >= 0 && req.client >= 0);
    socklen_t len = sizeof(req.addr);
    CHECK(!bind(req.server, (void *)&req.addr, len));
    CHECK(!getsockname(req.server, (void *)&req.addr, &len) && req.addr.sin_port);
    req.next = next_fd(req.server);
    if (type == SOCK_STREAM) {
        CHECK(!listen(req.server, 4));
        bad_address(&req);
    }
    interrupt(&req, 0);
    interrupt(&req, 1);
    timeout_wait(&req);
    CHECK(!close(req.client) && !close(req.server));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && (!strcmp(argv[1], "guest") || !strcmp(argv[1], "direct")));
    struct sigaction act = {.sa_handler = handler};
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGPIPE, &act, NULL));
    sigset_t mask;
    CHECK(!sigemptyset(&mask) && !sigaddset(&mask, SIGPIPE) && !sigaddset(&mask, SIGUSR1));
    CHECK(!pthread_sigmask(SIG_UNBLOCK, &mask, NULL));
    exercise(SOCK_STREAM);
    exercise(SOCK_DGRAM);
    puts("PASS-SIGNALS-LOCAL");
    if (!strcmp(argv[1], "guest")) {
        int net = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
        CHECK(net >= 0 && !setns(net, CLONE_NEWNET) && !close(net));
        exercise(SOCK_STREAM);
        exercise(SOCK_DGRAM);
        puts("PASS-SIGNALS-WORKNET");
    }
    return 0;
}
