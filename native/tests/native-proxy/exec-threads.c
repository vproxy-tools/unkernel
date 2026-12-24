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

static void *worker_reject(void *unused)
{
    (void)unused;
    send_byte(from_peer[1]);
    receive_byte(to_peer[0]);
    /* Multi-threaded worker execve must return EOPNOTSUPP. */
    if (guest) {
        FAILS(execl(program, program, "after", "0", NULL), EOPNOTSUPP);
        FAILS(execl("/bin/sh", "sh", "-c", "exit 99", NULL), EOPNOTSUPP);
    }
    CHECK(!fcntl(8, F_SETFD, FD_CLOEXEC));
    CHECK(!fcntl(9, F_SETFD, FD_CLOEXEC));
    send_byte(from_peer[1]);
    return NULL;
}

static void *non_leader_only(void *unused)
{
    (void)unused;
    CHECK(!pthread_join(main_thread, NULL));
    CHECK(gettid() != getpid());
    /* Non-leader thread cannot exec even after leader has exited. */
    if (guest) {
        FAILS(execl(program, program, "after", "0", NULL), EOPNOTSUPP);
        FAILS(execl("/bin/sh", "sh", "-c", "exit 99", NULL), EOPNOTSUPP);
    }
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
        CHECK(!close(data) && !close(8) && !close(9));
        CHECK(!pthread_create(&worker, NULL, non_leader_only, NULL));
        pthread_exit(NULL);
    }

    pthread_t worker;
    CHECK(!pthread_create(&worker, NULL, worker_reject, NULL));
    receive_byte(from_peer[0]);
    if (guest) {
        /* Leader cannot exec while a sibling thread is alive. */
        FAILS(execl(program, program, "after", "0", NULL), EOPNOTSUPP);
        FAILS(execl("/bin/sh", "sh", "-c", "exit 99", NULL), EOPNOTSUPP);
    }
    send_byte(to_peer[1]);
    receive_byte(from_peer[0]);
    CHECK(!pthread_join(worker, NULL));
    CHECK(fcntl(8, F_GETFD) == FD_CLOEXEC && fcntl(9, F_GETFD) == FD_CLOEXEC);
    CHECK(execl(busy, busy, "unexpected", NULL) == -1 && errno == ETXTBSY);
    CHECK(dup2(data, 0) == 0 && !close(data));
    if (emu) {
        execl("/bin/sh", "sh", "-ec",
              "IFS= read -r line\n"
              "test \"$line\" = payload\n"
              "test ! -e /proc/self/fd/8\n"
              "test ! -e /proc/self/fd/9\n"
              "echo EMU-THREAD\n"
              "if test \"${REMAIN:-0}\" -gt 0\nthen\n"
              "  export REMAIN=$((REMAIN-1))\n"
              "  exec \"$1\" \"$2\" leader emu initial\n"
              "fi\nexit 53", "sh", program, busy, NULL);
    } else {
        char pid[32];
        snprintf(pid, sizeof(pid), "%d", getpid());
        execl(program, program, "after", pid, NULL);
    }
    CHECK(0);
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
