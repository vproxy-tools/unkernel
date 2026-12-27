/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Call Linux directly. libc substitutes *at and newer wait calls for many
 * legacy entry points, hiding numbering and argument-order errors. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    dprintf(2, "%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    return 1; \
} } while (0)

static int blocked[2], ready[2];

static void *reader(void *unused)
{
    char byte;
    (void)unused;
    if (write(ready[1], "!", 1) != 1)
        _exit(98);
    if (read(blocked[0], &byte, 1) > 0)
        _exit(99);
    return NULL;
}

/* A cancelled worker may be the last guest thread to exit. The group
 * status must survive even when the successful exit code is zero. */
static int exit_with_readers(int status)
{
    pthread_t thread;
    char byte;
    CHECK(!pipe(blocked) && !pipe(ready));
    for (int i = 0; i < 6; ++i) {
        CHECK(!pthread_create(&thread, NULL, reader, NULL));
        CHECK(read(ready[0], &byte, 1) == 1);
    }
    usleep(10000);
    _exit(status);
}

static void *replace(void *unused)
{
    (void)unused;
    execl("/abi", "abi", "replaced", NULL);
    perror("thread exec");
    _exit(97);
}

static int exec_with_readers(int worker)
{
    pthread_t thread;
    char byte;
    CHECK(!pipe(blocked) && !pipe(ready));
    CHECK(dup2(ready[0], 80) == 80 && dup3(ready[1], 81, O_CLOEXEC) == 81);
    CHECK(!pthread_create(&thread, NULL, reader, NULL));
    CHECK(read(80, &byte, 1) == 1);
    CHECK(execl("/missing", "missing", NULL) == -1 && errno == ENOENT);
    CHECK(write(81, "x", 1) == 1);
    CHECK(!pthread_create(&thread, NULL, reader, NULL));
    if (!worker)
        replace(NULL);
    CHECK(!pthread_create(&thread, NULL, replace, NULL));
    for (;;)
        pause();
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "replaced")) {
        char byte;
        CHECK(getpid() == 1 && syscall(SYS_gettid) == 1);
        CHECK(fcntl(81, F_GETFD) == -1 && errno == EBADF);
        CHECK(read(80, &byte, 1) == 1 && byte == 'x');
        return exit_with_readers(0);
    }
    if (argc == 2 && !strcmp(argv[1], "leader"))
        return exec_with_readers(0);
    if (argc == 2 && !strcmp(argv[1], "worker"))
        return exec_with_readers(1);
    if (argc == 2)
        return exit_with_readers(atoi(argv[1]));
    struct stat st;
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = UINT64_C(0x12345678deadbeef)};
    struct epoll_event got[2] = {};
    int p[2];

    CHECK(syscall(SYS_getuid) == 0 && syscall(SYS_getppid) == 0);
    CHECK(syscall(SYS_chdir, "/tmp") == 0);
#ifdef __x86_64__
    _Static_assert(sizeof(struct stat) == 144 && sizeof(event) == 12, "x86-64 UAPI");
    CHECK(syscall(SYS_mkdir, "d", 0700) == 0);
    int fd = syscall(SYS_creat, "d/new", 0600);
    CHECK(fd >= 0);
    CHECK(syscall(SYS_write, fd, "xyz", 3) == 3);
    CHECK(syscall(SYS_fsync, fd) == 0);
    CHECK(syscall(SYS_dup2, fd, fd) == fd);
    CHECK(syscall(SYS_close, fd) == 0);
    CHECK(syscall(SYS_rename, "d/new", "d/file") == 0);
    CHECK(syscall(SYS_link, "d/file", "d/hard") == 0);
    CHECK(syscall(SYS_symlink, "file", "d/link") == 0);
    CHECK(syscall(SYS_chmod, "d/file", 0640) == 0);
    CHECK(syscall(SYS_access, "d/file", R_OK) == 0);
    CHECK(syscall(SYS_stat, "d/link", &st) == 0);
    CHECK(st.st_size == 3 && st.st_nlink == 2 && (st.st_mode & 0777) == 0640);
    CHECK(syscall(SYS_lstat, "d/link", &st) == 0 && S_ISLNK(st.st_mode));
    char buf[8] = {};
    CHECK(syscall(SYS_readlink, "d/link", buf, sizeof(buf)) == 4 && buf[3] == 'e');
    CHECK(syscall(SYS_open, "d/link", O_NOFOLLOW) < 0 && errno == ELOOP);
    CHECK(syscall(SYS_open, "d/file", O_DIRECTORY) < 0 && errno == ENOTDIR);
    CHECK(syscall(SYS_unlink, "d/hard") == 0);
    CHECK(syscall(SYS_unlink, "d/link") == 0);
    CHECK(syscall(SYS_unlink, "d/file") == 0);
    CHECK(syscall(SYS_rmdir, "d") == 0);
    CHECK(syscall(SYS_pipe, p) == 0);
    int ep = syscall(SYS_epoll_create, 1);
#else
    _Static_assert(sizeof(struct stat) == 128 && sizeof(event) == 16, "arm64 UAPI");
    CHECK(syscall(SYS_pipe2, p, 0) == 0);
    int ep = syscall(SYS_epoll_create1, 0);
#endif
    CHECK(ep >= 0);
    int on = 1;
    CHECK(syscall(SYS_ioctl, p[0], FIONBIO, &on) == 0);
    CHECK((syscall(SYS_fcntl, p[0], F_GETFL) & O_NONBLOCK) != 0);
    on = 0;
    CHECK(syscall(SYS_ioctl, p[0], FIONBIO, &on) == 0);
    CHECK((syscall(SYS_fcntl, p[0], F_GETFL) & O_NONBLOCK) == 0);
    CHECK(syscall(SYS_fstat, p[0], &st) == 0 && S_ISFIFO(st.st_mode));
    CHECK(syscall(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, p[0], &event) == 0);
    CHECK(syscall(SYS_write, p[1], "!", 1) == 1);
    got[1].data.u64 = 42;
#ifdef __x86_64__
    CHECK(syscall(SYS_epoll_wait, ep, got, 2, 1000) == 1);
#else
    CHECK(syscall(SYS_epoll_pwait, ep, got, 2, 1000, NULL, 8) == 1);
#endif
    CHECK(got[0].events == EPOLLIN && got[0].data.u64 == event.data.u64);
    CHECK(got[1].data.u64 == 42);
    puts("PASS native syscall ABI");
    return 0;
}
