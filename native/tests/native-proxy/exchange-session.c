/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* ABI v9 UKN_EXCHANGE protocol verification: invalid flags, OOB slices, open
 * PUSH rejection, atomic REPLY+RECV on NONBLOCK/EINTR/STOP, 5-in-1 combined
 * exchange, 60-64 KiB inline PULL overflow fallback, and EFAULT retry. */
#define _GNU_SOURCE
#include "uk_native.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "exchange-session.c:%d: %s (errno=%d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static volatile sig_atomic_t got_sigusr1;
static void on_sigusr1(int sig) { (void)sig; got_sigusr1 = 1; }

struct sig_target {
    pthread_t tid;
};

static void *send_usr1_later(void *arg)
{
    struct sig_target *t = arg;
    usleep(30000);
    pthread_kill(t->tid, SIGUSR1);
    return NULL;
}

static int run_child(void)
{
    /* 1. Trigger open("/no/such") -> server checks open rejects PUSH. */
    errno = 0;
    CHECK(open("/no/such", O_RDONLY) == -1 && errno == ENOENT);

    /* 2. Trigger prepared read(0, buf, 16) -> server tests REPLY+PUSH+EINTR & 5-in-1. */
    char rbuf[16] = {0};
    CHECK(read(0, rbuf, 16) == 16 && !memcmp(rbuf, "EXCHANGE_INLINE!", 16));

    /* 3. Trigger prepared write(1, big, 62*1024) -> tests >60 KiB inline PULL overflow! */
    static uint8_t big[62 * 1024];
    for (size_t i = 0; i < sizeof(big); i++)
        big[i] = (uint8_t)((i * 37 + 11) & 0xff);
    CHECK(write(1, big, sizeof(big)) == (ssize_t)sizeof(big));

    /* 4. Final small write(1, "DONE", 4) -> tests EFAULT retry + atomic NONBLOCK REPLY+RECV. */
    CHECK(write(1, "DONE", 4) == 4);
    _exit(0);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--child"))
        return run_child();

    struct sigaction sa = { .sa_handler = on_sigusr1 };
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);

    int control = open("/proc/unkernel", O_RDWR | O_CLOEXEC);
    CHECK(control >= 0);
    struct ukn_config cfg = { UKN_VERSION, 8, 8, 0 };
    int session = ioctl(control, UKN_CREATE, &cfg);
    CHECK(session >= 0 && close(control) == 0);

    static uint8_t pull_buf[UKN_SLOT_SIZE];
    static uint8_t push_buf[UKN_SLOT_SIZE];
    struct ukn_exchange ex;

    /* 1. Invalid flags / reserved / bounds checks. */
    memset(&ex, 0, sizeof(ex));
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* neither REPLY nor RECV */
    ex.flags = UKN_EX_RECV | (1U << 31);
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* unknown flag */
    ex.flags = UKN_EX_RECV;
    ex.reserved = 1;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* reserved != 0 */
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_RECV | UKN_EX_PUSH_DATA;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* PUSH without REPLY */
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY | UKN_EX_PULL_INLINE;
    ex.resp.id = 1; ex.resp.action = UKN_RETURN;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* PULL without RECV */
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_RECV | UKN_EX_PULL_INLINE;
    ex.pull_addr = 0; ex.pull_cap = UKN_DATA_SIZE;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* NULL pull_addr */
    ex.pull_addr = (__u64)(uintptr_t)pull_buf;
    ex.pull_cap = UKN_SLOT_SIZE + 1;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* pull_cap > UKN_SLOT_SIZE */
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY | UKN_EX_PUSH_DATA;
    ex.resp.id = 1; ex.resp.action = UKN_RETURN;
    ex.push_addr = (__u64)(uintptr_t)push_buf;
    ex.push_offset = UKN_PAGE_SIZE;
    ex.push_len = UKN_DATA_SIZE + 1;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* offset + push_len > UKN_SLOT_SIZE */
    ex.push_offset = 0;
    ex.push_len = UKN_SLOT_SIZE + 1;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* push_len > UKN_SLOT_SIZE */
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY;
    ex.resp.id = 1; ex.resp.action = UKN_COPY_IN;
    ex.resp.self_signal = SIGXFSZ;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* signal on non-RETURN */
    ex.resp.action = UKN_RETURN;
    ex.resp.self_signal = 65;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* invalid signal */
    ex.resp.self_signal = 0;
    ex.resp.reserved[1] = 1;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINVAL); /* reserved response byte */
    ex.resp.reserved[1] = 0;
    ex.resp.self_signal = SIGXFSZ;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), ENOENT); /* valid format, no such request */

    /* 2. Pure NONBLOCK RECV on empty queue -> EAGAIN. */
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_RECV | UKN_EX_NONBLOCK;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EAGAIN);

    /* 3. Pure blocking RECV interrupted by SIGUSR1 -> EINTR. */
    struct sig_target st = { .tid = pthread_self() };
    pthread_t sigth;
    got_sigusr1 = 0;
    CHECK(pthread_create(&sigth, NULL, send_usr1_later, &st) == 0);
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_RECV;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EINTR);
    CHECK(got_sigusr1 == 1);
    pthread_join(sigth, NULL);

    /* Launch bound static child. */
    int exe = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    CHECK(exe >= 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(setsid() >= 0);
        CHECK(close(0) == 0 && close(1) == 0 && close(2) == 0);
        CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        struct ukn_bind bind = {
            .slot = 0, .generation = 1,
            .streams = UKN_STREAM(0) | UKN_STREAM(1) | UKN_STREAM(2),
            .image_fd = exe,
        };
        CHECK(ioctl(session, UKN_BIND_SLOT, &bind) == 0);
        CHECK(close(session) == 0);
        char *const args[] = { "exchange-session", "--child", NULL };
        char *const envp[] = { NULL };
        syscall(SYS_execveat, exe, "", args, envp, AT_EMPTY_PATH);
        _exit(127);
    }
    CHECK(close(exe) == 0);

    /* Expect UKN_EXEC via UKN_EXCHANGE(RECV). */
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_RECV | UKN_EX_PULL_INLINE;
    ex.pull_addr = (__u64)(uintptr_t)pull_buf;
    ex.pull_cap = UKN_DATA_SIZE;
    CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0);
    CHECK((ex.out_flags & UKN_EX_GOT_REQ) && !(ex.out_flags & UKN_EX_PULLED));
    CHECK(ex.req.type == UKN_EXEC && ex.req.slot == 0);

    /* Event 1: open("/no/such") with inline PULL (skip any static glibc startup syscalls). */
    for (;;) {
        memset(&ex, 0, sizeof(ex));
        ex.flags = UKN_EX_RECV | UKN_EX_PULL_INLINE;
        ex.pull_addr = (__u64)(uintptr_t)pull_buf;
        ex.pull_cap = UKN_DATA_SIZE;
        CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0);
        CHECK((ex.out_flags & (UKN_EX_GOT_REQ | UKN_EX_PULLED)) == (UKN_EX_GOT_REQ | UKN_EX_PULLED));
        CHECK(ex.req.type == UKN_SYSCALL);
        if (ex.req.nr == SYS_openat
#ifdef SYS_open
            || ex.req.nr == SYS_open
#endif
            )
            break;
        struct ukn_request skip = ex.req;
        memset(&ex, 0, sizeof(ex));
        ex.flags = UKN_EX_REPLY;
        ex.resp.id = skip.id;
        ex.resp.slot = skip.slot;
        ex.resp.action = UKN_RETURN;
        ex.resp.result = -ENOSYS;
        CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0);
    }
    struct ukn_slot *pslot = (struct ukn_slot *)pull_buf;
    CHECK(strcmp((char *)pslot->data, "/no/such") == 0);

    /* Verify open REJECTS UKN_EX_PUSH_DATA with -EPROTO! */
    struct ukn_request open_req = ex.req;
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY | UKN_EX_PUSH_DATA;
    ex.resp.id = open_req.id;
    ex.resp.slot = open_req.slot;
    ex.resp.action = UKN_RETURN;
    ex.resp.result = -ENOENT;
    ex.push_addr = (__u64)(uintptr_t)push_buf;
    ex.push_offset = UKN_PAGE_SIZE;
    ex.push_len = 8;
    FAILS(ioctl(session, UKN_EXCHANGE, &ex), EPROTO);

    /* 5-in-1 atomic REPLY(-ENOENT) + RECV(next = read(0, ..., 16)) + PULL_INLINE! */
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY | UKN_EX_RECV | UKN_EX_PULL_INLINE;
    ex.resp.id = open_req.id;
    ex.resp.slot = open_req.slot;
    ex.resp.action = UKN_RETURN;
    ex.resp.result = -ENOENT;
    ex.pull_addr = (__u64)(uintptr_t)pull_buf;
    ex.pull_cap = UKN_DATA_SIZE;
    CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0);
    CHECK((ex.out_flags & (UKN_EX_GOT_REQ | UKN_EX_PULLED)) == (UKN_EX_GOT_REQ | UKN_EX_PULLED));
    CHECK(ex.req.type == UKN_SYSCALL && ex.req.nr == SYS_read && ex.req.prepared == 16);

    /* Event 2: 5-in-1 REPLY(PUSH_DATA 16 bytes) + RECV(62 KiB write!) + PULL_INLINE overflow! */
    struct ukn_request read_req = ex.req;
    memcpy(push_buf, "EXCHANGE_INLINE!", 16);
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY | UKN_EX_PUSH_DATA | UKN_EX_RECV | UKN_EX_PULL_INLINE;
    ex.resp.id = read_req.id;
    ex.resp.slot = read_req.slot;
    ex.resp.action = UKN_RETURN;
    ex.resp.arg = 1;
    ex.resp.len = 16;
    ex.resp.result = 16;
    ex.push_addr = (__u64)(uintptr_t)push_buf;
    ex.push_offset = UKN_PAGE_SIZE;
    ex.push_len = 16;
    ex.pull_addr = (__u64)(uintptr_t)pull_buf;
    ex.pull_cap = UKN_DATA_SIZE;
    CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0);
    CHECK((ex.out_flags & (UKN_EX_GOT_REQ | UKN_EX_PULLED)) == (UKN_EX_GOT_REQ | UKN_EX_PULLED));
    CHECK(ex.req.type == UKN_SYSCALL && ex.req.nr == SYS_write && ex.req.input_len == 62 * 1024);
    /* Overflow: >60 KiB data -> only metadata pulled inline; fetch 62 KiB via UKN_TRANSFER! */
    CHECK(ex.pull_offset == 0 && ex.pull_len == ukn_metadata_size(&ex.req));
    static uint8_t big_rx[62 * 1024];
    struct ukn_transfer xfer = {
        .id = ex.req.id, .task = ex.req.task, .call_id = ex.req.call_id,
        .addr = (__u64)(uintptr_t)big_rx, .slot = ex.req.slot, .generation = ex.req.generation,
        .direction = UKN_PULL, .offset = UKN_PAGE_SIZE, .len = 62 * 1024,
    };
    CHECK(ioctl(session, UKN_TRANSFER, &xfer) == 0);
    for (size_t i = 0; i < sizeof(big_rx); i++)
        CHECK(big_rx[i] == (uint8_t)((i * 37 + 11) & 0xff));

    /* Event 3: Test atomic REPLY + NONBLOCK RECV returning 0 (even if next hasn't arrived)
     * and EFAULT retry on unmapped pull_addr! */
    struct ukn_request big_req = ex.req;
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY | UKN_EX_RECV | UKN_EX_NONBLOCK;
    ex.resp.id = big_req.id;
    ex.resp.slot = big_req.slot;
    ex.resp.action = UKN_RETURN;
    ex.resp.result = 62 * 1024;
    CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0); /* NEVER returns EAGAIN after REPLY! */

    /* If event 4 wasn't already returned, test EFAULT retry with bad pull_addr! */
    if (!(ex.out_flags & UKN_EX_GOT_REQ)) {
        memset(&ex, 0, sizeof(ex));
        ex.flags = UKN_EX_RECV | UKN_EX_PULL_INLINE;
        ex.pull_addr = 0x1000ULL; /* unmapped! */
        ex.pull_cap = UKN_DATA_SIZE;
        FAILS(ioctl(session, UKN_EXCHANGE, &ex), EFAULT);

        /* Retry with valid pull_addr -> MUST still receive the exact preserved event! */
        memset(&ex, 0, sizeof(ex));
        ex.flags = UKN_EX_RECV | UKN_EX_PULL_INLINE;
        ex.pull_addr = (__u64)(uintptr_t)pull_buf;
        ex.pull_cap = UKN_DATA_SIZE;
        CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0);
        CHECK((ex.out_flags & (UKN_EX_GOT_REQ | UKN_EX_PULLED)) == (UKN_EX_GOT_REQ | UKN_EX_PULLED));
    }
    CHECK(ex.req.type == UKN_SYSCALL && ex.req.nr == SYS_write && ex.req.input_len == 4);
    CHECK(memcmp(pslot->data, "DONE", 4) == 0);

    /* Reply to write("DONE") and receive UKN_EXIT in one exchange! */
    struct ukn_request done_req = ex.req;
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY | UKN_EX_RECV;
    ex.resp.id = done_req.id;
    ex.resp.slot = done_req.slot;
    ex.resp.action = UKN_RETURN;
    ex.resp.result = 4;
    CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0);
    CHECK((ex.out_flags & UKN_EX_GOT_REQ) && ex.req.type == UKN_EXIT && ex.req.result == 0);

    /* Verify UKN_STOP -> UKN_EXCHANGE(RECV) returns 0 with UKN_EX_STOPPED. */
    CHECK(ioctl(session, UKN_STOP) == 0);
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_RECV;
    CHECK(ioctl(session, UKN_EXCHANGE, &ex) == 0);
    CHECK((ex.out_flags & UKN_EX_STOPPED) && !(ex.out_flags & UKN_EX_GOT_REQ));

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(close(session) == 0);
    puts("PASS UKN_EXCHANGE validation, 5-in-1 coalescing, 62KiB overflow, EFAULT retry & atomicity");
    return 0;
}
