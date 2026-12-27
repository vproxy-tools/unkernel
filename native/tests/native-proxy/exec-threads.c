/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "exec-threads:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static int to_peer[2], from_peer[2], emu, guest;
static char *program, *busy;
static pthread_t main_thread;

static void send_byte(int fd)
{
    CHECK(write(fd, "!", 1) == 1);
}

static void receive_byte(int fd)
{
    char c;
    CHECK(read(fd, &c, 1) == 1 && c == '!');
}

static void reject_cross_mode(void)
{
    if (guest) {
        FAILS(execl("/bin/sh", "sh", "-c", "exit 99", NULL), EOPNOTSUPP);
        /* A script on :rx still hands off to its Guest interpreter. */
        FAILS(execl("/rx/handoff", "handoff", NULL), EOPNOTSUPP);
    }
}

static void replace(int by_fd)
{
    char pid[32];
    snprintf(pid, sizeof(pid), "%d", getpid());
    if (by_fd) {
        int fd = open(program, O_RDONLY | O_CLOEXEC);
        char *args[] = {program, "after", pid, NULL};
        CHECK(fd >= 0);
        execveat(fd, "", args, environ, AT_EMPTY_PATH);
    } else {
        execl(program, program, "after", pid, NULL);
    }
    CHECK(0);
}

static void *worker_main(void *arg)
{
    const char *mode = arg;
    send_byte(from_peer[1]);
    receive_byte(to_peer[0]);
    reject_cross_mode();
    CHECK(!fcntl(8, F_SETFD, FD_CLOEXEC));
    CHECK(!fcntl(9, F_SETFD, FD_CLOEXEC));
    send_byte(from_peer[1]);
    if (!strcmp(mode, "worker"))
        replace(1);
    if (!strcmp(mode, "leader"))
        receive_byte(to_peer[0]);
    return NULL;
}

static void *non_leader_only(void *unused)
{
    (void)unused;
    CHECK(!pthread_join(main_thread, NULL));
    CHECK(gettid() != getpid());
    reject_cross_mode();
    if (!emu)
        replace(0);
    puts("NONLEADER-REJECTED");
    fflush(stdout);
    _exit(53);
}

static void run(const char *mode)
{
    int data = open("data", O_RDONLY | O_CLOEXEC), lib = open(LIBM, O_RDONLY | O_CLOEXEC);
    CHECK(data >= 0 && data < 7 && lib >= 0 && lib < 7);
    CHECK(dup3(data, 8, 0) == 8 && dup3(lib, 9, 0) == 9);
    CHECK(!close(lib));
    CHECK(!pipe2(to_peer, O_CLOEXEC) && !pipe2(from_peer, O_CLOEXEC));

    if (!strcmp(mode, "nonleader")) {
        pthread_t worker;
        main_thread = pthread_self();
        CHECK(!fcntl(8, F_SETFD, FD_CLOEXEC) && !fcntl(9, F_SETFD, FD_CLOEXEC));
        CHECK(dup2(data, 0) == 0 && !close(data));
        CHECK(!pthread_create(&worker, NULL, non_leader_only, NULL));
        pthread_exit(NULL);
    }

    pthread_t worker;
    CHECK(dup2(data, 0) == 0 && !close(data));
    CHECK(!pthread_create(&worker, NULL, worker_main, (void *)mode));
    receive_byte(from_peer[0]);
    reject_cross_mode();
    /* Host staging failure must leave the other thread and FDs usable. */
    FAILS(execl(busy, busy, "unexpected", NULL), ETXTBSY);
    send_byte(to_peer[1]);
    receive_byte(from_peer[0]);
    if (!strcmp(mode, "worker")) {
        /* The worker replaces the process while the leader is blocked. */
        pthread_join(worker, NULL);
        CHECK(0);
    }
    CHECK(fcntl(8, F_GETFD) == FD_CLOEXEC && fcntl(9, F_GETFD) == FD_CLOEXEC);
    if (!strcmp(mode, "leader"))
        replace(0);
    CHECK(!pthread_join(worker, NULL));
    if (emu) {
        execl("/bin/sh", "sh", "-ec",
              "IFS= read -r line\n"
              "test \"$line\" = payload\n"
              "test ! -e /proc/self/fd/8\n"
              "test ! -e /proc/self/fd/9\n"
              "echo EMU-THREAD\n"
              "if test \"${REMAIN:-0}\" -gt 0\nthen\n"
              "  export REMAIN=$((REMAIN-1))\n"
              "  exec \"$1\" \"$2\" joined emu initial\n"
              "fi\nexit 53", "sh", program, busy, NULL);
        CHECK(0);
    }
    replace(0);
}

static int after(pid_t pid)
{
    CHECK(pid == getpid() && gettid() == pid && !kill(pid, 0));
    char bytes[8];
    CHECK(read(0, bytes, 8) == 8 && !memcmp(bytes, "payload\n", 8));
    CHECK(fcntl(8, F_GETFD) == -1 && errno == EBADF);
    CHECK(fcntl(9, F_GETFD) == -1 && errno == EBADF);
    CHECK(dup2(0, 9) == 9 && !close(9));
    /* The surviving task must still be able to create and reap a child. */
    int status;
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child)
        _exit(getppid() == pid ? 43 : 93);
    CHECK(waitpid(child, &status, 0) == child && status == (43 << 8));
    puts("NATIVE-THREAD");
    return 53;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "after"))
        return after(atoi(argv[2]));
    CHECK(argc == 5);
    program = argv[0];
    busy = argv[1];
    emu = !strcmp(argv[3], "emu");
    guest = getenv("UK_GUEST") != NULL;
    if (!strcmp(argv[4], "initial"))
        run(argv[2]);
    int status;
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child)
        run(argv[2]);
    CHECK(waitpid(child, &status, 0) == child && status == (53 << 8));
    CHECK(waitpid(child, NULL, WNOHANG) == -1 && errno == ECHILD);
    return 0;
}
