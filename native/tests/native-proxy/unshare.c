/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/close_range.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "unshare.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))
#define RANGE(first, last, flags) syscall(SYS_close_range, first, last, flags)

enum mode { BOUNDED, CLOEXEC, TAIL, EMPTY };
static pthread_barrier_t barrier;
static int is_guest;

static void sync_pair(void)
{
    int rc = pthread_barrier_wait(&barrier);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void descriptor(int fd, int library, int flags)
{
    char buf[4];
    CHECK(fcntl(fd, F_GETFD) == flags);
    CHECK(pread(fd, buf, 4, 0) == 4 && !memcmp(buf, library ? "\177ELF" : "abcd", 4));
}

static void *shared_worker(void *unused)
{
    (void)unused;
    FAILS(RANGE(8, 5, CLOSE_RANGE_UNSHARE), EINVAL);
    FAILS(RANGE(5, 8, CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC | (1U << 31)), EINVAL);
    if (is_guest) {
        /* CLOSE_RANGE_UNSHARE on a shared FD table returns EOPNOTSUPP. */
        FAILS(RANGE(5, 8, CLOSE_RANGE_UNSHARE), EOPNOTSUPP);
        FAILS(RANGE(5, 8, CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC), EOPNOTSUPP);
        FAILS(RANGE(64, UINT_MAX, CLOSE_RANGE_UNSHARE), EOPNOTSUPP);
    }
    descriptor(5, 0, 0);
    descriptor(6, 1, 0);
    CHECK(!fcntl(5, F_SETFD, FD_CLOEXEC) && !fcntl(6, F_SETFD, FD_CLOEXEC));
    sync_pair();
    sync_pair();
    descriptor(5, 0, 0);
    descriptor(6, 1, 0);
    return NULL;
}

static void exercise_private(enum mode mode)
{
    CHECK(open("data", O_RDONLY) == 3 && open(LIBM, O_RDONLY) == 4);
    for (int fd = 5; fd <= 10; ++fd)
        CHECK(dup(fd % 2 ? 3 : 4) == fd);
    CHECK(!close(7));
    unsigned first = mode == EMPTY ? 64 : 5;
    unsigned last = mode == EMPTY || mode == TAIL ? UINT_MAX : 8;
    unsigned flags = CLOSE_RANGE_UNSHARE | (mode == CLOEXEC ? CLOSE_RANGE_CLOEXEC : 0);
    /* Private single-threaded FD table allows CLOSE_RANGE_UNSHARE. */
    CHECK(!RANGE(first, last, flags));
    descriptor(3, 0, 0);
    descriptor(4, 1, 0);
    int replaced = mode == BOUNDED || mode == TAIL;
    if (replaced) {
        for (int fd = 5; fd <= 8; fd++)
            FAILS(fcntl(fd, F_GETFD), EBADF);
        CHECK(dup(4) == 5 && dup(3) == 6);
    } else if (mode == CLOEXEC) {
        descriptor(5, 0, FD_CLOEXEC);
        descriptor(6, 1, FD_CLOEXEC);
        descriptor(8, 1, FD_CLOEXEC);
    }
    if (mode == TAIL) {
        FAILS(fcntl(9, F_GETFD), EBADF);
        FAILS(fcntl(10, F_GETFD), EBADF);
    } else {
        descriptor(9, 0, 0);
        descriptor(10, 1, 0);
    }
    CHECK(!RANGE(3, UINT_MAX, 0));
}

static void exercise_shared(void)
{
    CHECK(open("data", O_RDONLY) == 3 && open(LIBM, O_RDONLY) == 4);
    for (int fd = 5; fd <= 10; ++fd)
        CHECK(dup(fd % 2 ? 3 : 4) == fd);
    CHECK(!close(7));
    CHECK(!pthread_barrier_init(&barrier, NULL, 2));
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, shared_worker, NULL));
    sync_pair();
    descriptor(5, 0, FD_CLOEXEC);
    descriptor(6, 1, FD_CLOEXEC);
    CHECK(!fcntl(5, F_SETFD, 0) && !fcntl(6, F_SETFD, 0));
    sync_pair();
    CHECK(!pthread_join(thread, NULL) && !pthread_barrier_destroy(&barrier));
    CHECK(!RANGE(3, UINT_MAX, 0));
}

static void *accept_one(void *arg)
{
    int guest = *(int *)arg;
    sync_pair();
    int fd = accept(3, NULL, NULL);
    CHECK(fd == 5 && !fcntl(3, F_GETFD) && !fcntl(4, F_GETFD));
    CHECK(write(fd, "X", 1) == 1);
    if (!guest)
        CHECK(!close(fd));
    return NULL;
}

static void pending(int guest)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    CHECK(socket(AF_INET, SOCK_STREAM, 0) == 3 && socket(AF_INET, SOCK_STREAM, 0) == 4);
    CHECK(!bind(3, (void *)&addr, len) && !listen(3, 1));
    CHECK(!getsockname(3, (void *)&addr, &len) && addr.sin_port);
    CHECK(!pthread_barrier_init(&barrier, NULL, 2));
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, accept_one, &guest));
    sync_pair();
    struct timespec delay = {.tv_nsec = 60000000};
    CHECK(!clock_nanosleep(CLOCK_MONOTONIC, 0, &delay, NULL));
    /* A sleeping accept has reserved 5 without publishing it. */
    CHECK(dup(3) == 6 && !close(6));
    FAILS(fcntl(5, F_GETFD), EBADF);
    unsigned flags = CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC;
    if (guest) {
        FAILS(execl("/rx/unshare", "unshare", "unexpected", NULL), EOPNOTSUPP);
        FAILS(execl("/bin/sh", "sh", "-c", "exit 97", NULL), EOPNOTSUPP);
        FAILS(RANGE(UINT_MAX, UINT_MAX, flags), EOPNOTSUPP);
        FAILS(RANGE(3, 5, flags), EOPNOTSUPP);
        /* Plain close_range overlapping the pending reservation fails with EBUSY. */
        FAILS(RANGE(3, 5, CLOSE_RANGE_CLOEXEC), EBUSY);
        CHECK(!fcntl(3, F_GETFD) && !fcntl(4, F_GETFD));
    } else {
        CHECK(!RANGE(3, 5, flags));
        CHECK(fcntl(3, F_GETFD) == FD_CLOEXEC && fcntl(4, F_GETFD) == FD_CLOEXEC);
    }
    CHECK(!connect(4, (void *)&addr, len));
    CHECK(!pthread_join(thread, NULL) && !pthread_barrier_destroy(&barrier));
    char c;
    CHECK(read(4, &c, 1) == 1 && c == 'X');
    if (guest) {
        CHECK(!fcntl(5, F_GETFD) && !close(5));
        CHECK(!RANGE(3, 5, flags) && fcntl(3, F_GETFD) == FD_CLOEXEC);
    } else {
        FAILS(fcntl(5, F_GETFD), EBADF);
    }
    CHECK(!close(3) && !close(4));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && (!strcmp(argv[1], "guest") || !strcmp(argv[1], "direct")));
    is_guest = !strcmp(argv[1], "guest");
    int fd = open("data", O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd == 3 && write(fd, "abcd", 4) == 4 && !close(fd));
    exercise_shared();
    for (enum mode mode = BOUNDED; mode <= EMPTY; ++mode)
        exercise_private(mode);
    pending(is_guest);
    puts("PASS-UNSHARE");
    return 0;
}
