/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
_Static_assert(sizeof(struct epoll_event) == 12 && offsetof(struct epoll_event, data) == 4, "x64");
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
_Static_assert(sizeof(struct epoll_event) == 16 && offsetof(struct epoll_event, data) == 8, "arm64");
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "waits.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

enum { SIG_BYTES = 8, MAX_POLL = 8192, MAX_SELECT = 65536 };
static const uint64_t first = 0x81ac674512345678ULL, second = 0xed52ca9012345678ULL;
static volatile sig_atomic_t caught;
static int lib, file, guest;

struct endpoint {
    int fd;
    struct sockaddr_in addr;
};

static struct endpoint bound(void)
{
    struct endpoint ep = {.fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0),
                          .addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}};
    socklen_t len = sizeof(ep.addr);
    CHECK(ep.fd >= 0 && !bind(ep.fd, (void *)&ep.addr, len));
    CHECK(!getsockname(ep.fd, (void *)&ep.addr, &len) && ep.addr.sin_port);
    return ep;
}

static void notify(struct endpoint *ep)
{
    CHECK(sendto(ep->fd, "x", 1, 0, (void *)&ep->addr, sizeof(ep->addr)) == 1);
}

static void receive(int fd, int flags)
{
    char c;
    CHECK(recv(fd, &c, 1, flags) == 1 && c == 'x');
}

static void mixed(struct endpoint *ep)
{
    int high = fcntl(ep->fd, F_DUPFD_CLOEXEC, 130);
    CHECK(high >= 130 && high < FD_SETSIZE);
    int dead = dup(ep->fd);
    CHECK(dead >= 0 && dead < high && !close(dead));
    struct pollfd list[] = {
        {lib, POLLIN | POLLOUT, 0}, {file, POLLIN, 0}, {high, POLLIN, -1},
        {-1, POLLIN, -1}, {dead, 0, 0}, {lib, POLLIN, 0},
    };
    CHECK(poll(list, 6, 0) == 4);
    CHECK(list[0].revents == (POLLIN | POLLOUT) && list[1].revents == POLLIN);
    CHECK(!list[2].revents && !list[3].revents && list[4].revents == POLLNVAL);
    CHECK(list[5].revents == POLLIN);
    fd_set r, w, x;
    FD_ZERO(&r);
    FD_SET(dead, &r);
    struct timeval zero = {0};
    FAILS(select(high + 1, &r, NULL, NULL, &zero), EBADF);
    FD_ZERO(&r);
    FD_SET(lib, &r);
    FD_SET(file, &r);
    FD_SET(high, &r);
    w = x = r;
    CHECK(select(high + 1, &r, &w, &x, &zero) == 5);
    CHECK(FD_ISSET(lib, &r) && FD_ISSET(file, &r) && !FD_ISSET(high, &r));
    CHECK(FD_ISSET(lib, &w) && FD_ISSET(file, &w) && FD_ISSET(high, &w));
    CHECK(!FD_ISSET(lib, &x) && !FD_ISSET(file, &x) && !FD_ISSET(high, &x));

    notify(ep);
    receive(ep->fd, MSG_PEEK);
    struct timespec now = {0};
    static struct pollfd many[MAX_POLL + 1];
    memset(many, 0xff, sizeof(many));
    many[0] = (struct pollfd){lib, POLLIN, 0};
    many[MAX_POLL - 1] = (struct pollfd){high, POLLIN, 0};
    CHECK(syscall(SYS_ppoll, many, MAX_POLL, &now, NULL, SIG_BYTES) == 2);
    CHECK(many[0].revents == POLLIN && many[MAX_POLL - 1].revents == POLLIN);
    CHECK(!many[MAX_POLL - 2].revents && many[MAX_POLL].revents == -1);
    uint64_t bits[MAX_SELECT / 64 + 1] = {0};
    bits[high / 64] |= 1ULL << (high % 64);
    bits[lib / 64] |= 1ULL << (lib % 64);
    CHECK(syscall(SYS_pselect6, MAX_SELECT, bits, NULL, NULL, &now, NULL) == 2);
    CHECK((bits[high / 64] >> (high % 64)) & 1);
    CHECK((bits[lib / 64] >> (lib % 64)) & 1);
    if (guest) {
        FAILS(syscall(SYS_ppoll, many, MAX_POLL + 1, &now, NULL, SIG_BYTES), EINVAL);
        FAILS(syscall(SYS_pselect6, MAX_SELECT + 1, bits, NULL, NULL, &now, NULL), EINVAL);
    }
    receive(high, 0);
    CHECK(!close(high));
}

static void interest(int ep, int op, int fd, unsigned flags, uint64_t data)
{
    struct epoll_event ev = {.events = flags, .data.u64 = data};
    CHECK(!epoll_ctl(ep, op, fd, &ev));
}

static void one(int ep, uint64_t expected)
{
    struct epoll_event ev;
    CHECK(epoll_wait(ep, &ev, 1, 3000) == 1);
    CHECK(ev.events == EPOLLIN && ev.data.u64 == expected);
}

static void modes(int ep, struct endpoint *a, struct endpoint *b)
{
    struct epoll_event events[3], ev = {.events = EPOLLIN};
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, lib, &ev), EPERM);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, file, &ev), EPERM);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, ep, &ev), EINVAL);
    FAILS(epoll_ctl(ep, EPOLL_CTL_DEL, a->fd, NULL), ENOENT);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, a->fd, (void *)-1), EFAULT);
    /* A successful MSG_PEEK can precede the socket's wakeup on SMP.
     * Observe both notifications before testing the zero-time LT scan.
     * ONESHOT keeps the first descriptor from starving the second. */
    interest(ep, EPOLL_CTL_ADD, a->fd, EPOLLIN | EPOLLONESHOT, first);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, a->fd, &ev), EEXIST);
    interest(ep, EPOLL_CTL_ADD, b->fd, EPOLLIN | EPOLLONESHOT, second);
    notify(a);
    notify(b);
    CHECK(epoll_wait(ep, &ev, 1, 3000) == 1 && ev.events == EPOLLIN);
    CHECK(ev.data.u64 == first || ev.data.u64 == second);
    one(ep, ev.data.u64 == first ? second : first);
    receive(a->fd, MSG_PEEK);
    receive(b->fd, MSG_PEEK);
    interest(ep, EPOLL_CTL_MOD, a->fd, EPOLLIN, first);
    interest(ep, EPOLL_CTL_MOD, b->fd, EPOLLIN, second);
    /* LT repeats both ready events. The unused tail must be untouched,
     * even when the application's event stride is only twelve bytes. */
    for (int i = 0; i < 2; ++i) {
        memset(events, 0x5a, sizeof(events));
        struct epoll_event tail;
        memcpy(&tail, &events[2], sizeof(tail));
        CHECK(epoll_wait(ep, events, 3, 0) == 2);
        CHECK(events[0].events == EPOLLIN && events[1].events == EPOLLIN);
        uint64_t x = events[0].data.u64, y = events[1].data.u64;
        CHECK((x == first && y == second) || (x == second && y == first));
        CHECK(!memcmp(&tail, &events[2], sizeof(tail)));
    }
    CHECK(!epoll_ctl(ep, EPOLL_CTL_DEL, a->fd, NULL));
    receive(a->fd, 0);
    interest(ep, EPOLL_CTL_MOD, b->fd, EPOLLIN | EPOLLET, first);
    one(ep, first);
    CHECK(!epoll_wait(ep, events, 3, 0));
    receive(b->fd, 0);
    notify(b);
    one(ep, first);
    interest(ep, EPOLL_CTL_MOD, b->fd, EPOLLIN | EPOLLONESHOT, second);
    one(ep, second);
    receive(b->fd, 0);
    notify(b);
    receive(b->fd, MSG_PEEK);
    CHECK(!epoll_wait(ep, events, 3, 0));
    interest(ep, EPOLL_CTL_MOD, b->fd, EPOLLIN | EPOLLONESHOT, first);
    one(ep, first);
    receive(b->fd, 0);
    CHECK(!epoll_ctl(ep, EPOLL_CTL_DEL, b->fd, NULL));
}

/* Linux pselect6 takes a pointer/length pair as its final argument. */
struct sig_arg { const sigset_t *mask; size_t size; };

static long millis(void)
{
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void timeouts(int ep)
{
    struct epoll_event ev;
    struct timespec t = {.tv_nsec = 1000000000}, short_wait = {.tv_nsec = 30000000};
    sigset_t mask;
    CHECK(!sigemptyset(&mask));
    struct sig_arg invalid = {&mask, 4};
    FAILS(syscall(SYS_ppoll, NULL, 0, &t, NULL, SIG_BYTES), EINVAL);
    FAILS(syscall(SYS_ppoll, NULL, 0, &short_wait, &mask, 4), EINVAL);
    FAILS(syscall(SYS_pselect6, 0, NULL, NULL, NULL, &short_wait, &invalid), EINVAL);
    FAILS(syscall(SYS_epoll_pwait, ep, &ev, 1, 0, &mask, 4), EINVAL);
    FAILS(syscall(SYS_epoll_pwait2, ep, &ev, 1, &t, NULL, SIG_BYTES), EINVAL);
    FAILS(syscall(SYS_epoll_pwait2, ep, &ev, 0, NULL, NULL, SIG_BYTES), EINVAL);
    FAILS(syscall(SYS_ppoll, (void *)-1, 1, &short_wait, NULL, SIG_BYTES), EFAULT);
    long start = millis();
    t = short_wait;
    CHECK(!syscall(SYS_ppoll, NULL, 0, &t, NULL, SIG_BYTES) && !t.tv_sec && !t.tv_nsec);
    t = short_wait;
    CHECK(!syscall(SYS_pselect6, 0, NULL, NULL, NULL, &t, NULL) && !t.tv_sec && !t.tv_nsec);
    t = short_wait;
    CHECK(!syscall(SYS_epoll_pwait2, ep, &ev, 1, &t, NULL, SIG_BYTES));
    CHECK(!t.tv_sec && t.tv_nsec == short_wait.tv_nsec && millis() - start >= 75);
}

enum method { PPOLL, PSELECT, PWAIT, PWAIT2,
#ifdef __x86_64__
              POLL, SELECT, WAIT,
#endif
              METHODS };

static void wait_one(enum method method, int ep, int fd, const sigset_t *during, int intr)
{
    struct timespec timeout = {.tv_sec = 3};
    struct sig_arg arg = {during, SIG_BYTES};
    struct epoll_event ev = {0};
    struct pollfd p[] = {{fd, POLLIN, -1}, {lib, 0, -1}};
    fd_set r, x;
    FD_ZERO(&r);
    FD_SET(fd, &r);
    FD_ZERO(&x);
    FD_SET(lib, &x);
    int n = (fd > lib ? fd : lib) + 1;
    long ret;
    switch (method) {
    case PPOLL:
        ret = syscall(SYS_ppoll, p, 2, &timeout, during, SIG_BYTES);
        break;
    case PSELECT:
        ret = syscall(SYS_pselect6, n, &r, NULL, &x, &timeout, &arg);
        break;
    case PWAIT:
        ret = syscall(SYS_epoll_pwait, ep, &ev, 1, 3000, during, SIG_BYTES);
        break;
    case PWAIT2:
        ret = syscall(SYS_epoll_pwait2, ep, &ev, 1, &timeout, during, SIG_BYTES);
        break;
#ifdef __x86_64__
    case POLL:
        ret = syscall(SYS_poll, p, 2, 3000);
        break;
    case SELECT: {
        struct timeval tv = {.tv_sec = 3};
        ret = syscall(SYS_select, n, &r, NULL, &x, &tv);
        CHECK(tv.tv_sec >= 0 && tv.tv_sec < 3);
        break;
    }
    case WAIT:
        ret = syscall(SYS_epoll_wait, ep, &ev, 1, 3000);
        break;
#endif
    default:
        _Exit(91);
    }
    if (intr) {
        CHECK(ret == -1 && errno == EINTR && caught == SIGUSR1);
        if (method == PPOLL)
            CHECK(!p[0].revents && !p[1].revents);
        if (method == PSELECT)
            CHECK(FD_ISSET(fd, &r) && FD_ISSET(lib, &x));
        return;
    }
    CHECK(ret == 1 && !caught);
    if (method == PPOLL || method == PSELECT)
        CHECK(timeout.tv_sec >= 0 && timeout.tv_sec < 3);
    if (method == PWAIT2)
        CHECK(timeout.tv_sec == 3 && !timeout.tv_nsec);
    switch (method) {
#ifdef __x86_64__
    case POLL:
#endif
    case PPOLL:
        CHECK(p[0].revents == POLLIN && !p[1].revents);
        break;
#ifdef __x86_64__
    case SELECT:
#endif
    case PSELECT:
        CHECK(FD_ISSET(fd, &r) && !FD_ISSET(lib, &x));
        break;
    default:
        CHECK(ev.events == EPOLLIN && ev.data.u64 == first);
    }
}

static void on_signal(int sig)
{
    caught = sig;
}

static void *sender(void *arg)
{
    struct timespec delay = {.tv_nsec = 30000000};
    CHECK(!clock_nanosleep(CLOCK_MONOTONIC, 0, &delay, NULL));
    notify(arg);
    return NULL;
}

static void restored(void)
{
    sigset_t after;
    CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &after));
    CHECK(sigismember(&after, SIGUSR1) == 1 && !sigismember(&after, SIGUSR2));
}

static void wakeups(int ep, struct endpoint *a)
{
    struct sigaction act = {.sa_handler = on_signal, .sa_flags = SA_RESTART};
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGUSR1, &act, NULL));
    sigset_t mask, during, saved;
    CHECK(!sigemptyset(&mask) && !sigaddset(&mask, SIGUSR1));
    CHECK(!sigemptyset(&during) && !sigaddset(&during, SIGUSR2));
    CHECK(!pthread_sigmask(SIG_SETMASK, &mask, &saved));
    interest(ep, EPOLL_CTL_ADD, a->fd, EPOLLIN, first);
    for (enum method i = PPOLL; i < METHODS; ++i) {
        if (i <= PWAIT2) {
            /* Queue before the wait to avoid a race with mask installation.
             * Even SA_RESTART must leave these waits interrupted. */
            CHECK(!pthread_kill(pthread_self(), SIGUSR1) && !caught);
            wait_one(i, ep, a->fd, &during, 1);
            restored();
            caught = 0;
        }
        pthread_t thread;
        CHECK(!pthread_create(&thread, NULL, sender, a));
        wait_one(i, ep, a->fd, &during, 0);
        restored();
        CHECK(!pthread_join(thread, NULL));
        receive(a->fd, 0);
    }
    CHECK(!pthread_sigmask(SIG_SETMASK, &saved, NULL));
}

static void wide_select(void)
{
    int p[2];
    CHECK(!pipe(p));
    fd_set writefds;
    FD_ZERO(&writefds);
    FD_SET(p[1], &writefds);
    struct timespec zero = {};
    CHECK(syscall(SYS_pselect6, 1024, NULL, &writefds, NULL, &zero, NULL) == 1);
    CHECK(FD_ISSET(p[1], &writefds));
    CHECK(!close(p[0]) && !close(p[1]));
}

static void exercise(void)
{
    struct endpoint a = bound(), b = bound();
    mixed(&a);
    FAILS(epoll_create1(1), EINVAL);
#ifdef __x86_64__
    FAILS(syscall(SYS_epoll_create, 0), EINVAL);
    int legacy = syscall(SYS_epoll_create, 1);
    CHECK(legacy >= 0 && !fcntl(legacy, F_GETFD) && !close(legacy));
#endif
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0 && fcntl(ep, F_GETFD) == FD_CLOEXEC);
    modes(ep, &a, &b);
    wide_select();
    timeouts(ep);
    wakeups(ep, &a);
    CHECK(!close(ep) && !close(a.fd) && !close(b.fd));
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "limit")) {
        struct pollfd list[257];
        memset(list, 0xff, sizeof(list));
        CHECK(!poll(list, 256, 0));
        FAILS(poll(list, 257, 0), EINVAL);
        return 0;
    }
    CHECK(argc == 2 && (!strcmp(argv[1], "guest") || !strcmp(argv[1], "direct")));
    guest = !strcmp(argv[1], "guest");
    lib = open(LIBM, O_RDONLY | O_CLOEXEC);
    file = open("ordinary", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(lib >= 0 && file >= 0);
    exercise();
    puts("PASS-WAITS-LOCAL");
    if (guest) {
        int net = open("/run/netns/hostnet", O_RDONLY | O_CLOEXEC);
        CHECK(net >= 0 && !setns(net, CLONE_NEWNET) && !close(net));
        exercise();
        puts("PASS-WAITS-HOSTNET");
    }
    CHECK(!close(lib) && !close(file) && !unlink("ordinary"));
    return 0;
}
