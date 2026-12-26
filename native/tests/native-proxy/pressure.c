/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "pressure.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    _Exit(90); \
} } while (0)

static int guest, limit, windows;
static pthread_attr_t attr;

static long millis(void)
{
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int field(const char *stats, const char *key)
{
    for (const char *line = stats; line; ) {
        if (!strncmp(line, key, strlen(key)) && line[strlen(key)] == ' ')
            return atoi(line + strlen(key) + 1);
        line = strchr(line, '\n');
        if (line)
            ++line;
    }
    fprintf(stderr, "missing %s in %s", key, stats);
    _Exit(91);
}

/* The proc reader is itself the only extra in_call. It is running and
 * cannot contribute to sleeping. No other Native process is launched. */
static void transport(int tasks, int sleeping)
{
    if (!guest)
        return;
    long start = millis();
    for (;;) {
        char stats[4096];
        int fd = open("/proc/kw_native_transport", O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0);
        ssize_t n = read(fd, stats, sizeof(stats) - 1);
        CHECK(n > 0 && !close(fd));
        stats[n] = 0;
        CHECK(field(stats, "task_limit") == limit && field(stats, "windows") == windows);
        if (field(stats, "tasks") == tasks && field(stats, "sleeping") == sleeping &&
            field(stats, "in_call") == sleeping + 1 && !field(stats, "queued") &&
            !field(stats, "active_windows") && !field(stats, "buffer_bytes") &&
            field(stats, "private_bytes") == (sleeping + 1) * 68 * 1024)
            return;
        if (millis() - start > 10000) {
            fprintf(stderr, "wanted %d tasks, %d sleeping\n%s", tasks, sleeping, stats);
            _Exit(92);
        }
        CHECK(!usleep(1000));
    }
}

/* Leave a sampling interval for the read-only Host observer. The main
 * thread independently confirms quiescence on both sides of the interval
 * and is the only thread allowed to release the waiting calls. */
static void observe(const char *stage, int tasks, int sleeping)
{
    transport(tasks, sleeping);
    printf("HOLD %s %d %d\n", stage, tasks, sleeping);
    CHECK(!fflush(stdout));
    if (guest) {
        CHECK(!usleep(250000));
        transport(tasks, sleeping);
    }
    printf("GO %s\n", stage);
    CHECK(!fflush(stdout));
}

struct sleeper {
    pthread_t thread;
    int start, parked;
    int request, reply;
};

static void *idle(void *arg)
{
    struct sleeper *s = arg;
    CHECK(!syscall(SYS_futex, &s->start, FUTEX_WAIT_PRIVATE, 0, NULL));
    if (s->request) {
        char byte;
        CHECK(read(s->request, &byte, 1) == 1 && byte == 'x');
        CHECK(write(s->reply, "y", 1) == 1);
    }
    return s;
}

static void park(struct sleeper *s)
{
    CHECK(!pthread_create(&s->thread, &attr, idle, s));
    /* A successful requeue proves this thread actually slept on its
     * Host futex. It stays asleep on the second key until explicitly woken. */
    long start = millis();
    for (;;) {
        long n = syscall(SYS_futex, &s->start, FUTEX_CMP_REQUEUE_PRIVATE, 0, 1, &s->parked, 0);
        if (n == 1)
            return;
        CHECK(!n && millis() - start < 5000 && !usleep(100));
    }
}

static void release(struct sleeper *s)
{
    void *ret;
    CHECK(syscall(SYS_futex, &s->parked, FUTEX_WAKE_PRIVATE, 1) == 1);
    CHECK(!pthread_join(s->thread, &ret) && ret == s);
}

static void capacity(void)
{
    struct sleeper *all = calloc(limit, sizeof(*all));
    CHECK(all);
    observe("baseline", 1, 0);
    int request[2], reply[2];
    CHECK(!pipe(request) && !pipe(reply));
    all[1].request = request[0];
    all[1].reply = reply[1];
    for (int i = 1; i < limit; ++i)
        park(&all[i]);
    if (guest)
        CHECK(pthread_create(&all->thread, &attr, idle, all) == EAGAIN);
    observe("full", limit, 0);
    char byte;
    CHECK(write(request[1], "x", 1) == 1);
    release(&all[1]);
    CHECK(read(reply[0], &byte, 1) == 1 && byte == 'y');
    CHECK(!close(request[0]) && !close(request[1]) && !close(reply[0]) && !close(reply[1]));
    all[1].request = 0;
    transport(limit - 1, 0);
    park(&all[1]);
    observe("reused", limit, 0);
    for (int i = 1; i < limit; ++i)
        release(&all[i]);
    free(all);
}

enum operation { EMPTY, FULL, ACCEPT, RECV, SEND, POLL, EPOLL };
enum { PAGE = 4096, BLOCK = 65536, BUDGET = 15000 };
struct job {
    pthread_t thread;
    pid_t tid;
    enum operation op;
    int fd, peer, ep, filled;
    struct sockaddr_in addr;
    unsigned char tag;
    atomic_int issued, done;
};
static pthread_barrier_t barrier;

static void sync_start(void)
{
    int ret = pthread_barrier_wait(&barrier);
    CHECK(!ret || ret == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void consume(int fd, int length, unsigned char tag)
{
    unsigned char buf[PAGE];
    while (length) {
        int n = read(fd, buf, length < PAGE ? length : PAGE);
        CHECK(n > 0);
        for (int i = 0; i < n; ++i)
            CHECK(buf[i] == tag);
        length -= n;
    }
}

static void setup_pipe(struct job *j)
{
    int p[2];
    CHECK(!pipe2(p, O_CLOEXEC));
    j->fd = p[j->op == FULL];
    j->peer = p[j->op != FULL];
    if (j->op == FULL) {
        unsigned char fill[PAGE];
        memset(fill, ~j->tag, sizeof(fill));
        CHECK(!fcntl(j->fd, F_SETFL, O_NONBLOCK));
        while (write(j->fd, fill, PAGE) == PAGE)
            j->filled += PAGE;
        CHECK(j->filled && errno == EAGAIN);
        CHECK(write(j->fd, fill, 1) == -1 && errno == EAGAIN);
        CHECK(!fcntl(j->fd, F_SETFL, 0));
    }
}

static void setup_tcp(struct job *j)
{
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(listener >= 0 && client >= 0);
    if (j->op == SEND) {
        int size = 8192;
        CHECK(!setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)));
        CHECK(!setsockopt(client, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    }
    j->addr.sin_family = AF_INET;
    j->addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(j->addr);
    CHECK(!bind(listener, (void *)&j->addr, len) && !listen(listener, 1));
    CHECK(!getsockname(listener, (void *)&j->addr, &len) && j->addr.sin_port);
    j->peer = client;
    if (j->op == ACCEPT) {
        j->fd = listener;
        return;
    }
    CHECK(!connect(client, (void *)&j->addr, len));
    int server = accept(listener, NULL, NULL);
    CHECK(server >= 0 && !close(listener));
    j->fd = server;
    if (j->op == EPOLL) {
        struct epoll_event ev = {.events = EPOLLIN, .data.fd = server};
        j->ep = epoll_create1(EPOLL_CLOEXEC);
        CHECK(j->ep >= 0 && !epoll_ctl(j->ep, EPOLL_CTL_ADD, server, &ev));
    }
    if (j->op == SEND) {
        j->fd = client;
        j->peer = server;
        unsigned char buf[BLOCK];
        memset(buf, ~j->tag, BLOCK);
        int partial = 0;
        for (;;) {
            ssize_t n = send(client, buf, BLOCK, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n == -1) {
                CHECK(errno == EAGAIN && partial);
                break;
            }
            CHECK(n > 0 && j->filled < 16 * BLOCK);
            partial |= n < BLOCK;
            j->filled += n;
        }
    }
}

static void *worker(void *arg)
{
    struct job *j = arg;
    unsigned char buf[BLOCK];
    memset(buf, j->op == SEND || j->op == FULL ? j->tag : ~j->tag, BLOCK);
    j->tid = syscall(SYS_gettid);
    sync_start();
    atomic_store(&j->issued, 1);
    switch (j->op) {
    case EMPTY:
        CHECK(read(j->fd, buf, PAGE) == PAGE);
        for (int i = 0; i < PAGE; ++i)
            CHECK(buf[i] == j->tag);
        break;
    case FULL:
        CHECK(write(j->fd, buf, PAGE) == PAGE);
        break;
    case ACCEPT: {
        int fd = accept(j->fd, NULL, NULL);
        CHECK(fd >= 0);
        consume(fd, 1, j->tag);
        CHECK(!close(fd));
        break;
    }
    case SEND:
        for (int sent = 0; sent < BLOCK;) {
            int n = send(j->fd, buf + sent, BLOCK - sent, MSG_NOSIGNAL);
            CHECK(n > 0);
            sent += n;
        }
        CHECK(!shutdown(j->fd, SHUT_WR));
        break;
    case POLL: {
        struct pollfd p = {.fd = j->fd, .events = POLLIN};
        CHECK(poll(&p, 1, BUDGET) == 1 && p.revents == POLLIN);
        consume(j->fd, 1, j->tag);
        break;
    }
    case EPOLL: {
        struct epoll_event ev;
        CHECK(epoll_wait(j->ep, &ev, 1, BUDGET) == 1);
        CHECK(ev.events == EPOLLIN && ev.data.fd == j->fd);
        consume(j->fd, 1, j->tag);
        CHECK(!epoll_wait(j->ep, &ev, 1, 0));
        break;
    }
    case RECV:
        CHECK(recv(j->fd, buf, sizeof(buf), 0) == 1 && buf[0] == j->tag);
        break;
    }
    CHECK(!atomic_exchange(&j->done, 1));
    return j;
}

static void linux_wait(struct job *j)
{
    char path[128], line[256];
    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", j->tid);
    long start = millis();
    for (;;) {
        int fd = open(path, O_RDONLY);
        CHECK(fd >= 0);
        ssize_t n = read(fd, line, sizeof(line) - 1);
        CHECK(n > 0 && !close(fd));
        line[n] = 0;
        char *end = strrchr(line, ')');
        CHECK(end);
        if (end[2] == 'S' || end[2] == 'D')
            return;
        CHECK(millis() - start < 5000 && !usleep(1000));
    }
}

/* Independent finite waits must still consume their original budget under
 * load. None of the blocked workers may finish when these expire. */
static void budgets(struct job *jobs)
{
    struct pollfd p = {.fd = jobs[POLL - ACCEPT].fd, .events = POLLIN};
    struct epoll_event ev;
    long start = millis();
    CHECK(!poll(&p, 1, 120) && !p.revents);
    long middle = millis();
    CHECK(!epoll_wait(jobs[EPOLL - ACCEPT].ep, &ev, 1, 120));
    long end = millis();
    CHECK(middle - start >= 100 && middle - start < 1500);
    CHECK(end - middle >= 100 && end - middle < 1500);
}

static void resume_one(struct job *j, int mixed)
{
    unsigned char buf[PAGE];
    memset(buf, j->tag, PAGE);
    int peer = mixed ? dup(j->peer) : j->peer;
    CHECK(peer >= 0 && !atomic_load(&j->done));
    switch (j->op) {
    case EMPTY:
        CHECK(write(peer, buf, PAGE) == PAGE);
        break;
    case FULL:
    case SEND:
        consume(peer, j->filled, ~j->tag);
        consume(peer, j->op == FULL ? PAGE : BLOCK, j->tag);
        break;
    case ACCEPT:
        CHECK(!connect(peer, (void *)&j->addr, sizeof(j->addr)));
        /* fall through */
    default:
        CHECK(send(peer, buf, 1, MSG_NOSIGNAL) == 1);
    }
    void *result;
    CHECK(!pthread_join(j->thread, &result) && result == j && atomic_load(&j->done));
    if (mixed)
        CHECK(!close(peer));
    if (j->op == EMPTY || j->op == FULL) {
        int reader = j->op == EMPTY ? j->fd : j->peer;
        CHECK(!fcntl(reader, F_SETFL, O_NONBLOCK));
        CHECK(read(reader, buf, 1) == -1 && errno == EAGAIN);
    }
    if (j->op == SEND)
        CHECK(!read(peer, buf, 1));
    if (j->op == EPOLL)
        CHECK(!close(j->ep));
    CHECK(!close(j->fd) && !close(j->peer));
}

enum { ARG_BYTES = 80 * 1024 };

/* Exercise sendmmsg/recvmmsg over AF_UNIX SOCK_DGRAM with multi-iovec payloads. */
static void batch(int sock, int sending)
{
    struct mmsghdr items[2] = {0};
    struct iovec iov[2][2];
    char a[2][2] = {0}, b[2][3] = {0};
    for (int i = 0; i < 2; i++) {
        struct msghdr *msg = &items[i].msg_hdr;
        if (sending) {
            memcpy(a[i], i ? "ef" : "ab", 2);
            memcpy(b[i], i ? "gh!" : "cd!", 3);
        }
        iov[i][0] = (struct iovec){a[i], 2};
        iov[i][1] = (struct iovec){b[i], 3};
        msg->msg_iov = iov[i];
        msg->msg_iovlen = 2;
    }
    if (sending)
        CHECK(sendmmsg(sock, items, 2, 0) == 2);
    else
        CHECK(recvmmsg(sock, items, 2, 0, NULL) == 2);
    for (int i = 0; i < 2; i++) {
        CHECK(items[i].msg_len == 5);
        if (!sending)
            CHECK(!memcmp(a[i], i ? "ef" : "ab", 2) && !memcmp(b[i], i ? "gh!" : "cd!", 3));
    }
    CHECK(!close(sock));
}

static void exec_batch(void)
{
    static char large[ARG_BYTES + 1];
    char number[32];
    int pair[2], status;
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
    for (int i = 0; i < ARG_BYTES; i++)
        large[i] = 'A' + i % 26;
    snprintf(number, sizeof(number), "%d", pair[1]);
    const char *image = guest ? "/rx/pressure" : "/proc/self/exe";
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(pair[0]);
        execl(image, image, "batch", number, large, NULL);
        _exit(93);
    }
    CHECK(!close(pair[1]));
    batch(pair[0], 1);
    CHECK(waitpid(child, &status, 0) == child && !status);
}

static void exercise(const char *stage, enum operation first, int types, int count)
{
    struct job *jobs = calloc(count, sizeof(*jobs));
    CHECK(jobs && !pthread_barrier_init(&barrier, NULL, count + 1));
    for (int i = 0; i < count; ++i) {
        struct job *j = &jobs[i];
        j->op = first + i % types;
        j->tag = i + 1;
        if (first == ACCEPT)
            setup_tcp(j);
        else
            setup_pipe(j);
        CHECK(!pthread_create(&j->thread, &attr, worker, j));
    }
    sync_start();
    for (int i = 0; i < count; ++i) {
        while (!atomic_load(&jobs[i].issued))
            CHECK(!usleep(100));
        if (!guest)
            linux_wait(&jobs[i]);
    }
    observe(stage, count + 1, count);
    if (types == 2)
        exec_batch();
    if (first == ACCEPT)
        budgets(jobs);
    for (int i = count - 1; i >= 0; --i)
        resume_one(&jobs[i], types == 2);
    CHECK(!pthread_barrier_destroy(&barrier));
    free(jobs);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "batch")) {
        CHECK(strlen(argv[3]) == ARG_BYTES);
        for (int i = 0; i < ARG_BYTES; i++)
            CHECK(argv[3][i] == 'A' + i % 26);
        batch(atoi(argv[2]), 0);
        return 0;
    }
    CHECK(argc == 4 && (!strcmp(argv[1], "direct") || !strcmp(argv[1], "guest")));
    guest = !strcmp(argv[1], "guest");
    limit = atoi(argv[2]);
    windows = atoi(argv[3]);
    CHECK(limit == 16 || limit == 128);
    CHECK(!pthread_attr_init(&attr) && !pthread_attr_setstacksize(&attr, 256 * 1024));
    capacity();
    int pipes = limit == 16 ? 14 : 32;
    exercise("empty", EMPTY, 1, pipes);
    exercise("full-pipes", FULL, 1, pipes);
    exercise("mixed", EMPTY, 2, pipes);
    exercise("local", ACCEPT, 5, 10);
    if (guest) {
        int net = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
        CHECK(net >= 0 && !setns(net, CLONE_NEWNET) && !close(net));
        exercise("worknet", ACCEPT, 5, 10);
    }
    CHECK(!pthread_attr_destroy(&attr));
    transport(1, 0);
    puts("PASS-PRESSURE");
    return 0;
}
