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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "signal-exec.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    _exit(92); \
} } while (0)
enum { GATE = 0, EVENTS = 1 };

static void hold(void)
{
    char c;
    CHECK(read(GATE, &c, 1) == 1);
    _exit(93);
}

static void marker(int fd, char want)
{
    char c;
    CHECK(read(fd, &c, 1) == 1 && c == want);
}

static void *change_rejected(void *emu)
{
    /* Multi-threaded execve is rejected with EOPNOTSUPP without killing siblings. */
    CHECK(execl(emu, "emu", "final", NULL) == -1 && errno == EOPNOTSUPP);
    CHECK(write(EVENTS, "R", 1) == 1);
    return NULL;
}

static void run_rejected(const char *native, char *emu)
{
    int events[2], gate[2], status;
    CHECK(!pipe2(events, O_CLOEXEC) && !pipe2(gate, O_CLOEXEC));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(dup2(events[1], EVENTS) == EVENTS && dup2(gate[0], GATE) == GATE);
        execl(native, "native", "worker", emu, NULL);
        CHECK(0);
    }
    CHECK(!close(events[1]) && !close(gate[0]));
    marker(events[0], 'R');
    CHECK(write(gate[1], "G", 1) == 1);
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(!close(events[0]) && !close(gate[1]));
}

static void run(int round, const char *native, char *emu)
{
    int events[2], gate[2], status;
    CHECK(!pipe2(events, O_CLOEXEC) && !pipe2(gate, O_CLOEXEC));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(dup2(events[1], EVENTS) == EVENTS && dup2(gate[0], GATE) == GATE);
        execl(native, "native", round == 0 ? "hold" : "change", emu, NULL);
        CHECK(0);
    }
    CHECK(!close(events[1]) && !close(gate[0]));
    marker(events[0], 'N');
    /* Pin down both sides of the handoff, then vary the send time
     * relative to the final Native write and the Guest ELF load. */
    if (round == 1)
        marker(events[0], 'E');
    if (round > 1 && round % 4) {
        struct timespec delay = {.tv_nsec = 25000L * (round % 16)};
        CHECK(!nanosleep(&delay, NULL));
    }
    CHECK(!kill(pid, SIGKILL));
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    CHECK(waitpid(pid, &status, WNOHANG) == -1 && errno == ECHILD);
    char c;
    ssize_t n = read(events[0], &c, 1);
    if (n == 1)
        CHECK(round > 1 && c == 'E' && !read(events[0], &c, 1));
    else
        CHECK(!n);
    CHECK(!close(events[0]) && !close(gate[1]));
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "final")) {
        CHECK(write(EVENTS, "E", 1) == 1);
        hold();
    }
    CHECK(argc == 3);
    if (!strcmp(argv[1], "worker")) {
        pthread_t thread;
        CHECK(!pthread_create(&thread, NULL, change_rejected, argv[2]));
        CHECK(!pthread_join(thread, NULL));
        char c;
        CHECK(read(GATE, &c, 1) == 1 && c == 'G');
        return 0;
    }
    if (!strcmp(argv[1], "hold")) {
        CHECK(write(EVENTS, "N", 1) == 1);
        hold();
    }
    if (!strcmp(argv[1], "change")) {
        CHECK(write(EVENTS, "N", 1) == 1);
        execl(argv[2], "emu", "final", NULL);
        CHECK(0);
    }
    for (int i = 0; i < 32; i++)
        run(i, argv[1], argv[2]);
    if (access("/proc/kw_native_stats", F_OK) == 0 || getenv("UK_GUEST"))
        run_rejected(argv[1], argv[2]);
    puts("PASS-SIGNAL-EXEC");
    return 0;
}
