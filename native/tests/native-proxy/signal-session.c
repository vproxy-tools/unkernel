/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "uk_native.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "signal-session.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static __u32 next_gen;

static struct ukn_request event(int session, unsigned type)
{
    struct pollfd p = { .fd = session, .events = POLLIN };
    struct ukn_request req;
    CHECK(poll(&p, 1, 5000) == 1 && (p.revents & POLLIN));
    CHECK(read(session, &req, sizeof(req)) == sizeof(req));
    CHECK(req.type == type && req.task && !req.slot && req.generation);
    return req;
}

static pid_t launch(int session, const char *app, struct ukn_signal *target,
                    struct ukn_transfer *transfer, struct ukn_slot *slot)
{
    /* Hold the first read RPC unanswered so that each task is alive
     * in slot zero until the session owner delivers the signal. */
    __u32 gen = ++next_gen;
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        int img = open(app, O_RDONLY | O_CLOEXEC);
        if (img < 0)
            _exit(92);
        struct ukn_bind bind = {
            .slot = 0, .generation = gen, .streams = UKN_STREAM(0), .image_fd = img,
        };
        close(0);
        close(1);
        close(2);
        if (setsid() < 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
            ioctl(session, UKN_BIND_SLOT, &bind))
            _exit(92);
        execl(app, app, NULL);
        _exit(93);
    }
    struct ukn_request exec = event(session, UKN_EXEC);
    struct ukn_request read = event(session, UKN_SYSCALL);
    CHECK(read.task == exec.task && read.generation == exec.generation);
    CHECK(read.id && read.call_id == read.id && (read.flags & UKN_REQ_PULL));
    target->task = exec.task;
    *transfer = (struct ukn_transfer){
        .id = read.id, .task = read.task, .call_id = read.call_id,
        .addr = (__u64)(uintptr_t)slot,
        .slot = read.slot, .generation = read.generation,
        .direction = UKN_PULL, .offset = 0,
        .len = read.input_len ? UKN_PAGE_SIZE + read.input_len : ukn_metadata_size(&read),
    };
    return pid;
}

static void reap(int session, pid_t pid, struct ukn_signal target)
{
    int status;
    CHECK(!ioctl(session, UKN_SIGNAL, &target));
    CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    struct ukn_request exit = event(session, UKN_EXIT);
    CHECK(exit.task == target.task && exit.result == status);
    FAILS(ioctl(session, UKN_SIGNAL, &target), ESRCH);
}

struct race {
    pthread_barrier_t ready;
    int fd;
    struct ukn_transfer xfer;
};

static void race_start(struct race *race)
{
    int rc = pthread_barrier_wait(&race->ready);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void *pull(void *arg)
{
    struct race *race = arg;
    race_start(race);
    int rc = ioctl(race->fd, UKN_TRANSFER, &race->xfer);
    CHECK(!rc || (rc == -1 && errno == ENOENT));
    return NULL;
}

/* Race a transfer against fatal exit. Either may win.
 * Once the old task has been reaped the descriptor must always be stale. */
static void race_exit(int fd, const char *app, struct ukn_slot *slot)
{
    struct race race = {.fd = fd};
    CHECK(!pthread_barrier_init(&race.ready, NULL, 2));
    for (int i = 0; i < 32; i++) {
        pthread_t worker;
        struct ukn_signal target = {.sig = SIGKILL, .flags = i & 1 ? UKN_SIGNAL_FORCE : 0};
        pid_t pid = launch(fd, app, &target, &race.xfer, slot);
        CHECK(!pthread_create(&worker, NULL, pull, &race));
        race_start(&race);
        reap(fd, pid, target);
        CHECK(!pthread_join(worker, NULL));
        FAILS(ioctl(fd, UKN_TRANSFER, &race.xfer), ENOENT);
    }
    CHECK(!pthread_barrier_destroy(&race.ready));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    int control = open("/proc/unkernel", O_RDWR | O_CLOEXEC);
    CHECK(control >= 3);
    struct ukn_config cfg = {UKN_VERSION, 16, 2, 0};
    FAILS(ioctl(control, UKN_CREATE, NULL), EFAULT);
    cfg.version--;
    FAILS(ioctl(control, UKN_CREATE, &cfg), EINVAL);
    cfg.version++;
    cfg.queue_limit = 0;
    FAILS(ioctl(control, UKN_CREATE, &cfg), EINVAL);
    cfg.queue_limit = cfg.task_limit + 1;
    FAILS(ioctl(control, UKN_CREATE, &cfg), EINVAL);
    cfg.queue_limit = 2;
    cfg.reserved = 1;
    FAILS(ioctl(control, UKN_CREATE, &cfg), EINVAL);
    cfg.reserved = 0;
    int a = ioctl(control, UKN_CREATE, &cfg), b = ioctl(control, UKN_CREATE, &cfg);
    CHECK(a > 2 && b > 2 && !close(control));
    struct ukn_signal one = {.sig = SIGKILL}, two = one, three = one;
    static struct ukn_slot slot_buf;
    struct ukn_slot *window = &slot_buf;
    CHECK(mmap(NULL, UKN_SLOT_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, a, 0) == MAP_FAILED &&
          errno == ENODEV);
    struct ukn_transfer initial, foreign, next, probe_xfer;
    pid_t first = launch(a, argv[1], &one, &initial, window);
    pid_t second = launch(b, argv[1], &two, &foreign, window);
    CHECK(one.task != two.task);
    struct ukn_memory stats;
    CHECK(!ioctl(a, UKN_MEMORY, &stats) && stats.pool_bytes == 0);
    CHECK(stats.private_bytes == sizeof(*window) && stats.peak_private_bytes == sizeof(*window));
    FAILS(ioctl(a, UKN_TRANSFER, NULL), EFAULT);
    FAILS(ioctl(a, UKN_TRANSFER, &foreign), ENOENT);
    probe_xfer = initial;
    probe_xfer.reserved = 1;
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), EINVAL);
    probe_xfer = initial;
    probe_xfer.addr = 0;
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), EINVAL);
    probe_xfer = initial;
    probe_xfer.addr = 1;
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), EFAULT);
    probe_xfer = initial;
    probe_xfer.direction = UKN_PUSH;
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), EPROTO);
    probe_xfer = initial;
    probe_xfer.generation++;
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), ENOENT);
    probe_xfer = initial;
    probe_xfer.call_id++;
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), ENOENT);
    probe_xfer = initial;
    probe_xfer.len = initial.len + 1;
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), EINVAL);
    probe_xfer.len = UKN_DATA_SIZE + 1;
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), EINVAL);
    CHECK(!ioctl(a, UKN_TRANSFER, &initial));
    CHECK(window->args[0] == 0 && window->args[2] == 11);
    FAILS(ioctl(a, UKN_TRANSFER, &initial), EALREADY);
    probe_xfer = initial;
    probe_xfer.direction = UKN_PUSH;
    probe_xfer.offset = UKN_PAGE_SIZE;
    probe_xfer.len = 0;
    probe_xfer.addr = 0;
    CHECK(!ioctl(a, UKN_TRANSFER, &probe_xfer));
    FAILS(ioctl(a, UKN_TRANSFER, &probe_xfer), EALREADY);
    FAILS(ioctl(a, UKN_SIGNAL, NULL), EFAULT);
    FAILS(ioctl(a, UKN_SIGNAL, &two), ESRCH);
    FAILS(ioctl(b, UKN_SIGNAL, &one), ESRCH);
    struct ukn_signal probe = {.task = one.task, .sig = 65};
    FAILS(ioctl(a, UKN_SIGNAL, &probe), EINVAL);
    probe.sig = 0;
    probe.flags = 2;
    FAILS(ioctl(a, UKN_SIGNAL, &probe), EINVAL);
    probe.flags = UKN_SIGNAL_FORCE;
    probe.sig = SIGTERM;
    FAILS(ioctl(a, UKN_SIGNAL, &probe), EINVAL);
    probe.sig = 0;
    probe.flags = 0;
    CHECK(!ioctl(a, UKN_SIGNAL, &probe));
    pid_t other = fork();
    CHECK(other >= 0);
    if (!other) {
        FAILS(ioctl(a, UKN_SIGNAL, &one), EPERM);
        FAILS(ioctl(a, UKN_MEMORY, &stats), EPERM);
        _exit(0);
    }
    int status;
    CHECK(waitpid(other, &status, 0) == other && !status);
    CHECK(!waitpid(-1, NULL, WNOHANG));
    reap(a, first, one);
    CHECK(!ioctl(a, UKN_MEMORY, &stats) && !stats.private_bytes);
    CHECK(stats.peak_private_bytes == sizeof(*window));
    CHECK(!ioctl(b, UKN_MEMORY, &stats) && stats.private_bytes == sizeof(*window));
    pid_t replacement = launch(a, argv[1], &three, &next, window);
    CHECK(three.task != one.task && three.task != two.task);
    CHECK(next.generation != initial.generation);
    FAILS(ioctl(a, UKN_TRANSFER, &initial), ENOENT);
    CHECK(!ioctl(a, UKN_TRANSFER, &next));
    FAILS(ioctl(a, UKN_SIGNAL, &one), ESRCH);
    CHECK(!waitpid(-1, NULL, WNOHANG));
    reap(b, second, two);
    three.flags = UKN_SIGNAL_FORCE;
    reap(a, replacement, three);
    race_exit(a, argv[1], window);
    CHECK(!ioctl(a, UKN_STOP));
    FAILS(ioctl(a, UKN_TRANSFER, &next), ESHUTDOWN);
    FAILS(ioctl(a, UKN_SIGNAL, &three), ESHUTDOWN);
    CHECK(!close(a) && !close(b));
    puts("PASS session ownership, transfer bounds, replay, stale generations and shutdown");
}
