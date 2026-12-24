/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "uk_native.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "queue-session.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)

static int session(int control)
{
    struct ukn_config cfg = {UKN_VERSION, 4, 2, 0};
    int fd = ioctl(control, UKN_CREATE, &cfg);
    CHECK(fd > 2);
    return fd;
}

static struct ukn_request take(int fd, unsigned type)
{
    struct pollfd p = {.fd = fd, .events = POLLIN};
    struct ukn_request req;
    CHECK(poll(&p, 1, 5000) == 1 && p.revents == POLLIN);
    CHECK(read(fd, &req, sizeof(req)) == sizeof(req));
    CHECK(req.task && req.generation == 1 && req.slot < 4 && (!type || req.type == type));
    return req;
}

static pid_t launch(int fd, const char *app, unsigned slot, int retry)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        int img = open(app, O_RDONLY | O_CLOEXEC);
        CHECK(img >= 0);
        struct ukn_bind bind = {
            .slot = slot, .generation = 1, .streams = UKN_STREAM(0), .image_fd = img,
        };
        close(0);
        close(1);
        close(2);
        CHECK(setsid() >= 0);
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        if (retry)
            CHECK(ioctl(fd, UKN_BIND_SLOT, &bind) == -1 && errno == ENOMEM);
        CHECK(!ioctl(fd, UKN_BIND_SLOT, &bind));
        execl(app, app, NULL);
        _exit(92);
    }
    CHECK(take(fd, UKN_EXEC).slot == slot);
    return pid;
}

static void reap(pid_t pid, int expected)
{
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == expected);
}

static void expect_count(const char *name, int target)
{
    char path[160];
    snprintf(path, sizeof(path), "/sys/module/unkernel/parameters/%s", name);
    for (int i = 0; i < 1000; i++) {
        int value;
        FILE *f = fopen(path, "r");
        CHECK(f && fscanf(f, "%d", &value) == 1 && !fclose(f));
        if (value == target)
            return;
        usleep(1000);
    }
    fprintf(stderr, "expected %s=%d\n", name, target);
    _exit(93);
}

static void full(int fd)
{
    struct pollfd p = {.fd = fd, .events = POLLIN};
    expect_count("waiting_space", 1);
    expect_count("queued_requests", 2);
    expect_count("active_windows", 0);
    CHECK(!poll(&p, 1, 0));
}

static void saturated(int control, const char *app, int stop)
{
    int fd = session(control);
    pid_t pid[4];
    pid[0] = launch(fd, app, 0, 0);
    struct ukn_request req = take(fd, UKN_SYSCALL);
    struct ukn_response answer = {
        .id = req.id, .slot = req.slot, .action = UKN_CHECK_OUT, .arg = 1, .len = 1,
    };
    CHECK(write(fd, &answer, sizeof(answer)) == sizeof(answer));
    struct ukn_request copy = take(fd, UKN_COPIED);
    CHECK(copy.result == 1 && copy.id != req.id && copy.call_id == req.id);
    CHECK(!ioctl(fd, UKN_PAUSE_SUBMISSIONS, 1UL));
    for (int i = 1; i < 4; i++)
        pid[i] = launch(fd, app, i, 0);
    full(fd);
    if (stop) {
        CHECK(!ioctl(fd, UKN_STOP));
        for (int i = 0; i < 4; i++)
            reap(pid[i], SIGKILL);
    } else {
        CHECK(!kill(pid[0], SIGUSR1));
        struct ukn_request cancel = take(fd, UKN_CANCEL_SYSCALL);
        CHECK(cancel.task == req.task && cancel.call_id == req.id &&
              (__u64)cancel.result == copy.id);
        answer = (struct ukn_response){
            .id = copy.id, .slot = copy.slot, .action = UKN_RETURN, .result = -EINTR,
        };
        CHECK(write(fd, &answer, sizeof(answer)) == sizeof(answer));
        CHECK(take(fd, UKN_EXIT).task == req.task);
        reap(pid[0], 73 << 8);
        CHECK(write(fd, &answer, sizeof(answer)) == -1 && errno == ENOENT);
        full(fd);
        CHECK(!ioctl(fd, UKN_PAUSE_SUBMISSIONS, 0UL));
        for (int i = 0; i < 6; i++) {
            req = take(fd, 0);
            CHECK(req.slot > 0);
            if (req.type == UKN_EXIT) {
                reap(pid[req.slot], 0);
            } else {
                CHECK(req.type == UKN_SYSCALL);
                answer = (struct ukn_response){
                    .id = req.id, .slot = req.slot, .action = UKN_RETURN,
                };
                CHECK(write(fd, &answer, sizeof(answer)) == sizeof(answer));
            }
        }
    }
    CHECK(!close(fd));
    expect_count("waiting_space", 0);
    expect_count("queued_requests", 0);
    expect_count("awaiting_replies", 0);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    int control = open("/proc/unkernel", O_RDWR | O_CLOEXEC);
    CHECK(control >= 3);
    saturated(control, argv[1], 0);
    saturated(control, argv[1], 1);
    int fd = session(control);
    CHECK(!ioctl(fd, UKN_FAIL_NEXT_ALLOC, (unsigned long)UKN_FAIL_BIND));
    pid_t child = launch(fd, argv[1], 0, 1);
    struct ukn_request req = take(fd, UKN_SYSCALL);
    struct ukn_response answer = {.id = req.id, .slot = req.slot, .action = UKN_RETURN};
    CHECK(write(fd, &answer, sizeof(answer)) == sizeof(answer));
    CHECK(take(fd, UKN_EXIT).task == req.task);
    reap(child, 0);
    CHECK(!ioctl(fd, UKN_FAIL_NEXT_ALLOC, (unsigned long)UKN_FAIL_REQUEST));
    child = launch(fd, argv[1], 1, 0);
    CHECK(take(fd, UKN_EXIT).slot == 1);
    reap(child, ENOMEM << 8);
    CHECK(!close(fd) && !close(control));
    expect_count("bindings", 0);
    expect_count("pending_requests", 0);
    expect_count("private_bytes", 0);
    puts("PASS saturated submission queue, cancellation, exit, stop and allocation rollback");
}
