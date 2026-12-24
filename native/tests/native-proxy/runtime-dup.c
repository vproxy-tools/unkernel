/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/close_range.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "runtime-dup.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static int guest;

static void readonly(int fd)
{
    struct stat st;
    char buf[4];
    CHECK((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY);
    CHECK(!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= 4096);
    CHECK(pread(fd, buf, 4, 0) == 4 && !memcmp(buf, "\177ELF", 4));
    FAILS(write(fd, "", 0), EBADF);
    FAILS(pwrite(fd, "", 0, 0), EBADF);
    FAILS(ftruncate(fd, st.st_size), EINVAL);
    CHECK(mmap(NULL, 4096, PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EACCES);
}

static void ordinary(int fd, const char *expected)
{
    char buf[5];
    CHECK((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDWR);
    CHECK(pread(fd, buf, 5, 0) == 5 && !memcmp(buf, expected, 5));
}

static void status_flags(int lib, int copy, int independent)
{
    CHECK(fcntl(lib, F_GETFD) == FD_CLOEXEC && !fcntl(copy, F_GETFD));
    CHECK(!fcntl(copy, F_SETFD, FD_CLOEXEC) && !fcntl(lib, F_SETFD, 0));
    CHECK(!fcntl(lib, F_GETFD) && fcntl(copy, F_GETFD) == FD_CLOEXEC);
    int initial = fcntl(lib, F_GETFL), mutable = O_NONBLOCK | O_APPEND;
    CHECK(initial >= 0 && !(initial & mutable) && fcntl(independent, F_GETFL) == initial);
    /* F_SETFL cannot turn an existing read-only description into a writer. */
    CHECK(!fcntl(copy, F_SETFL, initial | mutable | O_RDWR));
    CHECK(fcntl(lib, F_GETFL) == (initial | mutable));
    CHECK(fcntl(independent, F_GETFL) == initial);
    readonly(copy);
    if (guest) {
        int unsupported[] = {O_ASYNC, O_DIRECT, O_NOATIME};
        for (int i = 0; i < 3; ++i) {
            FAILS(fcntl(lib, F_SETFL, initial | unsupported[i]), EINVAL);
            CHECK(fcntl(copy, F_GETFL) == (initial | mutable));
        }
    }
    CHECK(!fcntl(lib, F_SETFL, initial) && fcntl(copy, F_GETFL) == initial);
}

struct reader {
    int copy, output;
};

static void *read_alias(void *arg)
{
    struct reader *r = arg;
    r->output = fcntl(r->copy, F_DUPFD_CLOEXEC, 12);
    CHECK(r->output == 12 && fcntl(r->output, F_GETFD) == FD_CLOEXEC);
    CHECK(!close(r->copy));
    char buf[2];
    CHECK(read(r->output, buf, 2) == 2 && !memcmp(buf, "LF", 2));
    CHECK(!fcntl(r->output, F_SETFD, 0));
    return NULL;
}

static int offsets(int lib, int copy, int independent)
{
    char buf[2];
    CHECK(read(lib, buf, 2) == 2 && !memcmp(buf, "\177E", 2));
    CHECK(lseek(copy, 0, SEEK_CUR) == 2 && !lseek(independent, 0, SEEK_CUR));
    struct reader r = {.copy = copy};
    pthread_t worker;
    CHECK(!pthread_create(&worker, NULL, read_alias, &r));
    CHECK(!pthread_join(worker, NULL));
    FAILS(fcntl(copy, F_GETFD), EBADF);
    CHECK(lseek(lib, 0, SEEK_CUR) == 4 && !fcntl(r.output, F_GETFD));
    CHECK(!lseek(independent, 0, SEEK_CUR));
    CHECK(dup3(lib, copy, O_CLOEXEC) == copy && fcntl(copy, F_GETFD) == FD_CLOEXEC);
    CHECK(!lseek(r.output, 0, SEEK_SET) && !lseek(copy, 0, SEEK_CUR));
    return r.output;
}

static void replacements(int lib, int file, int other, int copy)
{
    /* Same number preserves FD_CLOEXEC, two distinct numbers sharing one
     * description still apply the target descriptor flags. */
    CHECK(dup2(copy, copy) == copy && fcntl(copy, F_GETFD) == FD_CLOEXEC);
    FAILS(dup3(copy, copy, 0), EINVAL);
    CHECK(dup2(lib, copy) == copy && !fcntl(copy, F_GETFD));
    CHECK(dup3(lib, copy, O_CLOEXEC) == copy && fcntl(copy, F_GETFD) == FD_CLOEXEC);
    FAILS(dup3(file, copy, O_NONBLOCK), EINVAL);
    FAILS(dup2(-1, copy), EBADF);
    FAILS(dup2(lib, -1), EBADF);
    FAILS(fcntl(lib, F_DUPFD, -1), EINVAL);
    CHECK(fcntl(copy, F_GETFD) == FD_CLOEXEC);
    readonly(copy);

    CHECK(lseek(other, 57, SEEK_SET) == 57);
    CHECK(dup2(lib, other) == other && !lseek(other, 0, SEEK_CUR));
    CHECK(lseek(other, 9, SEEK_SET) == 9 && lseek(lib, 0, SEEK_CUR) == 9);
    CHECK(dup2(file, copy) == copy && !fcntl(copy, F_GETFD));
    ordinary(copy, "guest");
    CHECK(pwrite(copy, "G", 1, 0) == 1);
    ordinary(file, "Guest");
    CHECK(dup3(lib, file, O_CLOEXEC) == file && fcntl(file, F_GETFD) == FD_CLOEXEC);
    readonly(file);
    CHECK(lseek(file, 0, SEEK_CUR) == 9);
    CHECK(dup3(copy, other, O_CLOEXEC) == other && fcntl(other, F_GETFD) == FD_CLOEXEC);
    ordinary(other, "Guest");
    CHECK(dup2(lib, other) == other && !fcntl(other, F_GETFD));
    readonly(other);
    CHECK(pwrite(copy, "!", 1, 4) == 1);
    ordinary(copy, "Gues!");
}

static void mixed(int runtime, int file)
{
    struct pollfd p[] = {{runtime, POLLIN, 0}, {file, POLLOUT, 0}};
    CHECK(poll(p, 2, 0) == 2 && p[0].revents == POLLIN && p[1].revents == POLLOUT);
    fd_set r;
    FD_ZERO(&r);
    FD_SET(file, &r);
    FD_SET(runtime, &r);
    struct timeval t = {0};
    int n = (runtime > file ? runtime : file) + 1;
    CHECK(select(n, &r, NULL, NULL, &t) == 2 && FD_ISSET(file, &r) && FD_ISSET(runtime, &r));
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN};
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, runtime, &ev), EPERM);
    FAILS(epoll_ctl(ep, EPOLL_CTL_ADD, file, &ev), EPERM);
    CHECK(!close(ep));
}

static void ranges(int lib, int survivor)
{
    CHECK(!syscall(SYS_close_range, 4, 11, CLOSE_RANGE_CLOEXEC));
    CHECK(!fcntl(lib, F_GETFD) && !fcntl(survivor, F_GETFD));
    for (int i = 4; i <= 11; ++i) {
        if (i == 9)
            FAILS(fcntl(i, F_GETFD), EBADF);
        else
            CHECK(fcntl(i, F_GETFD) == FD_CLOEXEC);
    }
    CHECK(!syscall(SYS_close_range, 4, 11, 0));
    for (int i = 4; i <= 11; ++i)
        FAILS(fcntl(i, F_GETFD), EBADF);
    readonly(survivor);
    CHECK(!close(lib) && !close(survivor));
    int file = open("data", O_RDWR);
    CHECK(file == 3);
    ordinary(file, "Gues!");
    CHECK(!close(file));
}

static void regular(void)
{
    int lib = open(LIBM, O_RDONLY | O_CLOEXEC);
    int file = open("data", O_CREAT | O_EXCL | O_RDWR, 0600);
    int other = open(LIBM, O_RDONLY);
    CHECK(lib == 3 && file == 4 && other == 5 && write(file, "guest", 5) == 5);
    int copy = dup(lib);
    CHECK(copy == 6 && dup3(copy, 7, O_CLOEXEC) == 7 && dup2(lib, 8) == 8);
    CHECK(fcntl(lib, F_DUPFD, 10) == 10 && fcntl(copy, F_DUPFD_CLOEXEC, 10) == 11);
    CHECK(fcntl(7, F_GETFD) == FD_CLOEXEC && !fcntl(8, F_GETFD));
    CHECK(!fcntl(10, F_GETFD) && fcntl(11, F_GETFD) == FD_CLOEXEC);
    readonly(lib);
    readonly(7);
    readonly(8);
    readonly(10);
    readonly(11);
    status_flags(lib, copy, other);
    int survivor = offsets(lib, copy, other);
    char *private = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, copy, 0);
    char *shared = mmap(NULL, 4096, PROT_READ, MAP_SHARED, 11, 0);
    CHECK(private != MAP_FAILED && shared != MAP_FAILED);
    CHECK(!memcmp(private, "\177ELF", 4));
    private[0] = 'X';
    readonly(lib);
    replacements(lib, file, other, copy);
    mixed(file, copy);
    ranges(lib, survivor);
    /* Both descriptors were replaced or closed. Fault the shared page
     * only now, after the original library number has been reused. */
    CHECK(!memcmp(private, "XELF", 4) && !memcmp(shared, "\177ELF", 4));
    CHECK(!munmap(private, 4096) && !munmap(shared, 4096));
    puts("PASS-RUNTIME-DUP");
}

static void exhausted(void)
{
    enum { LIMIT = 16 };
    if (!guest) {
        struct rlimit limit = {LIMIT, LIMIT};
        CHECK(!setrlimit(RLIMIT_NOFILE, &limit));
    }
    int lib = open(LIBM, O_RDONLY | O_CLOEXEC), file = open("data", O_RDWR);
    CHECK(lib == 3 && file == 4);
    FAILS(dup2(lib, LIMIT), EBADF);
    FAILS(dup3(lib, LIMIT, O_CLOEXEC), EBADF);
    FAILS(fcntl(lib, F_DUPFD, LIMIT), EINVAL);
    FAILS(fcntl(lib, F_DUPFD_CLOEXEC, LIMIT), EINVAL);
    for (int i = 5; i < LIMIT; i++)
        CHECK(dup(i % 2 ? lib : file) == i);
    FAILS(dup(lib), EMFILE);
    FAILS(fcntl(lib, F_DUPFD_CLOEXEC, 5), EMFILE);
    FAILS(dup(file), EMFILE);
    /* Replacing a live descriptor needs no additional open slot. */
    CHECK(dup3(lib, 6, O_CLOEXEC) == 6 && fcntl(6, F_GETFD) == FD_CLOEXEC);
    readonly(6);
    CHECK(dup2(file, 5) == 5);
    ordinary(5, "Gues!");
    CHECK(!close(8));
    FAILS(fcntl(lib, F_DUPFD, 9), EMFILE);
    CHECK(fcntl(lib, F_DUPFD_CLOEXEC, 7) == 8 && fcntl(8, F_GETFD) == FD_CLOEXEC);
    readonly(8);
    CHECK(!syscall(SYS_close_range, 3, LIMIT - 1, 0));
    puts("PASS-RUNTIME-LIMIT");
}

int main(int argc, char **argv)
{
    CHECK(argc == 3 && (!strcmp(argv[1], "direct") || !strcmp(argv[1], "guest")));
    guest = !strcmp(argv[1], "guest");
    if (!strcmp(argv[2], "regular"))
        regular();
    else {
        CHECK(!strcmp(argv[2], "limit"));
        exhausted();
    }
    return 0;
}
