/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "waiter-lifetime.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)

/* The Host needs a temporary descriptor for the waiter. Exhaust its
 * table, confirm rollback leaves both kinds of CLOEXEC FD intact, then
 * make room for exactly that descriptor and try the same exec again. */
static void rollback(void)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        char *args[] = {"sh", "-c", "exit 47", NULL};
        char *env[] = {NULL};
        int lib = open("/etc/ld.so.cache", O_RDONLY | O_CLOEXEC);
        CHECK(lib >= 3);
        int last = -1;
        for (;;) {
            int fd = fcntl(1, F_DUPFD_CLOEXEC, 0);
            if (fd < 0)
                break;
            CHECK(fd < 96);
            last = fd;
        }
        CHECK(last == 95 && errno == EMFILE);
        CHECK(execve("/bin/sh", args, env) == -1 && errno == EMFILE);
        CHECK(fcntl(lib, F_GETFD) == FD_CLOEXEC && fcntl(last, F_GETFD) == FD_CLOEXEC);
        CHECK(!close(last));
        execve("/bin/sh", args, env);
        CHECK(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 47);
}

static pid_t start(int in, int out, int index)
{
    char code[16];
    snprintf(code, sizeof(code), "%d", 100 + index);
    char *args[] = {"sh", "-c", "printf R; read ignored; exit \"$1\"", "wait", code, NULL};
    char *env[] = {NULL};
    pid_t pid = vfork();
    if (!pid) {
        if (dup2(in, 0) != 0 || dup2(out, 1) != 1)
            _exit(92);
        execve("/bin/sh", args, env);
        _exit(93);
    }
    return pid;
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    int limit = atoi(argv[1]);
    CHECK(limit == 16 || limit == 128);
    int count = limit - 1;
    int gate[2], events[2], status;
    char byte;
    pid_t jobs[count];
    rollback();
    CHECK(!pipe2(gate, O_CLOEXEC) && !pipe2(events, O_CLOEXEC));
    for (int i = 0; i < count; i++) {
        jobs[i] = start(gate[0], events[1], i);
        CHECK(jobs[i] > 0 && read(events[0], &byte, 1) == 1 && byte == 'R');
        CHECK(!waitpid(jobs[i], NULL, WNOHANG));
    }
    CHECK(fork() == -1 && errno == EAGAIN);
    CHECK(!close(gate[0]) && !close(events[1]));
    int ready = open("/sync/ready", O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(ready >= 0 && !close(ready));
    CHECK(read(STDIN_FILENO, &byte, 1) == 1 && byte == 'G');
    for (int i = 0; i < count; i++)
        CHECK(!kill(jobs[i], 0));
    /* Keep the other children blocked while reaping a signaled child. */
    CHECK(!kill(jobs[0], SIGKILL));
    CHECK(waitpid(jobs[0], &status, 0) == jobs[0]);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    CHECK(!waitpid(-1, NULL, WNOHANG) && !close(gate[1]));
    for (int i = count - 1; i > 0; i--) {
        CHECK(waitpid(jobs[i], &status, 0) == jobs[i]);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 100 + i);
    }
    CHECK(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    CHECK(read(events[0], &byte, 1) == 0 && !close(events[0]));
    puts("WAITERS-REAPED");
    return 0;
}
