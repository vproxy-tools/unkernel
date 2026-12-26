/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "process-races.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(91); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static volatile sig_atomic_t caught, sender;
static int plain, library;
static atomic_int rounds, stop;

static void handler(int sig, siginfo_t *info, void *context)
{
    (void)context;
    caught = sig;
    sender = info->si_pid;
}

static void signals(int restart)
{
    struct sigaction action = {
        .sa_sigaction = handler, .sa_flags = SA_SIGINFO | (restart ? SA_RESTART : 0)
    };
    CHECK(!sigemptyset(&action.sa_mask) && !sigaction(SIGUSR1, &action, NULL));
    caught = sender = 0;
    pid_t parent = getpid(), child = fork();
    CHECK(child >= 0);
    if (!child) {
        /* Repeat until the parent can observe an interrupted wait even
         * when it loses the CPU immediately after fork. */
        for (int i = 0; i < 4; ++i) {
            usleep(25000);
            if (kill(parent, SIGUSR1))
                _exit(90);
        }
        _exit(27);
    }
    int status = -1;
    struct rusage usage;
    memset(&usage, 0xff, sizeof(usage));
    pid_t result = wait4(child, &status, 0, &usage);
    if (!restart) {
        CHECK(result == -1 && errno == EINTR && status == -1);
        do {
            result = wait4(child, &status, 0, &usage);
        } while (result < 0 && errno == EINTR);
    }
    CHECK(result == child && WIFEXITED(status) && WEXITSTATUS(status) == 27);
    CHECK(usage.ru_utime.tv_usec >= 0 && usage.ru_utime.tv_usec < 1000000);
    CHECK(caught == SIGUSR1 && sender == child);
    FAILS(waitpid(child, NULL, WNOHANG), ECHILD);
}

static void wait_fault(void)
{
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child)
        _exit(31);
    /* wait4 has already reaped the child when put_user fails. */
    FAILS(syscall(SYS_wait4, child, (void *)1, 0, NULL), EFAULT);
    FAILS(waitpid(child, NULL, WNOHANG), ECHILD);
}

enum { TARGET = 17 };

static void *replace(void *unused)
{
    (void)unused;
    while (!atomic_load(&stop)) {
        CHECK(dup3(library, TARGET, O_CLOEXEC) == TARGET);
        CHECK(!fcntl(plain, F_SETFD, FD_CLOEXEC));
        CHECK(dup3(plain, TARGET, 0) == TARGET);
        CHECK(!fcntl(plain, F_SETFD, 0));
        atomic_fetch_add(&rounds, 1);
    }
    return NULL;
}

static void snapshots(void)
{
    pthread_t thread;
    CHECK(dup2(plain, TARGET) == TARGET);
    CHECK(!pthread_create(&thread, NULL, replace, NULL));
    while (!atomic_load(&rounds))
        usleep(1000);
    for (int i = 0; i < 24; ++i) {
        /* A Host publication already in flight can reject a snapshot.
         * A successful fork must always see a complete replacement. */
        pid_t child = -1;
        for (int j = 0; j < 100 && child < 0; ++j) {
            child = fork();
            if (child < 0) {
                CHECK(errno == EAGAIN);
                usleep(1000);
            }
        }
        CHECK(child >= 0);
        if (!child) {
            int flags = fcntl(TARGET, F_GETFD);
            char bytes[4];
            if ((flags != FD_CLOEXEC && flags != 0) ||
                pread(TARGET, bytes, 4, 0) != 4 ||
                memcmp(bytes, flags ? "\177ELF" : "file", 4))
                _exit(61);
            if (close(TARGET) || dup2(plain, TARGET) != TARGET ||
                fcntl(TARGET, F_GETFD) || pread(TARGET, bytes, 4, 0) != 4 ||
                memcmp(bytes, "file", 4))
                _exit(62);
            _exit(0);
        }
        int status;
        CHECK(waitpid(child, &status, 0) == child);
        CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
        /* dup3 atomically replaces an open FD. Even if the kind of
         * descriptor changes, this number must never appear closed. */
        for (int j = 0; j < 256; ++j) {
            int flags = fcntl(TARGET, F_GETFD);
            CHECK(flags == 0 || flags == FD_CLOEXEC);
        }
    }
    if (access("/proc/kw_native_stats", F_OK) == 0)
        FAILS(syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0), EOPNOTSUPP);
    atomic_store(&stop, 1);
    CHECK(!pthread_join(thread, NULL) && atomic_load(&rounds) > 1);
    CHECK(!close(TARGET));
}

/* Fail in the Host after the Guest has allocated the child and copied
 * both kinds of descriptor. More attempts than slots expose leaks. */
static void rollback(void)
{
    for (int i = 0; i < 24; ++i) {
        pid_t ret = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
        if (!ret)
            _exit(92);
        CHECK(ret < 0 && errno == EAGAIN);
        FAILS(waitpid(-1, NULL, WNOHANG), ECHILD);
        int copy = dup(library);
        CHECK(copy >= 0 && !close(copy));
        CHECK(fcntl(library, F_GETFD) == FD_CLOEXEC && !fcntl(plain, F_GETFD));
    }
}

/* Two independent execs in the same Guest pidns share the same flat Level-1
 * Host pidns and communicate over a guest pipe. Cross-family visibility allows
 * kill(pid, 0), getpgid(pid), getsid(pid), and kill(-1, 0) while waitpid()
 * remains restricted to real children (ECHILD). */
static void separate_trees(int writer)
{
    pid_t pid = getpid();
    CHECK(getppid() > 0 && !kill(pid, 0));
    if (writer) {
        CHECK(write(STDOUT_FILENO, &pid, sizeof(pid)) == sizeof(pid));
        for (int i = 0; i < 500; ++i) {
            int fd = open("ack", O_RDONLY);
            if (fd >= 0) {
                CHECK(!close(fd));
                return;
            }
            CHECK(errno == ENOENT);
            usleep(10000);
        }
        _exit(93);
    }
    CHECK(read(STDIN_FILENO, &pid, sizeof(pid)) == sizeof(pid));
    CHECK(pid > 0 && pid != getpid());
    CHECK(!kill(pid, 0));
    CHECK(getpgrp() == getpid() && getsid(0) == getpid());
    CHECK(!kill(-pid, 0));
    CHECK(getpgid(pid) == pid);
    CHECK(getsid(pid) == pid);
    CHECK(!kill(-1, 0));
    FAILS(waitpid(pid, NULL, WNOHANG), ECHILD);
    int fd = open("ack", O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && !close(fd));
    char byte;
    CHECK(read(STDIN_FILENO, &byte, 1) == 0);
    puts("PASS-TREES");
}

int main(int argc, char **argv)
{
    if (argc == 2 && (!strcmp(argv[1], "writer") || !strcmp(argv[1], "reader"))) {
        separate_trees(!strcmp(argv[1], "writer"));
        return 0;
    }
    library = open(LIBM, O_RDONLY | O_CLOEXEC);
    plain = open("snapshot", O_CREAT | O_TRUNC | O_RDWR, 0600);
    CHECK(library >= 0 && plain >= 0 && write(plain, "file", 4) == 4);
    if (argc == 2 && !strcmp(argv[1], "rollback")) {
        rollback();
    } else {
        CHECK(argc == 1);
        signals(0);
        signals(1);
        wait_fault();
        snapshots();
    }
    CHECK(!close(plain) && !close(library));
    puts("PASS-PROCESS-RACES");
    return 0;
}
