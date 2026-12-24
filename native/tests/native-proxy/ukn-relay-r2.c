/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Direct Session Delegation verification: UKN_DELEGATE_SESSION, zero-hop
 * local session_fops read/write/poll/ioctl, pending_handoff FD-swap check,
 * UKN_RESOLVE_EXEC / UKN_PROVIDE_EXEC, and canonical PR_SET_SECCOMP. */
#define _GNU_SOURCE
#include "uk_native.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT 0x40000000U
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "ukn-relay-r2.c:%d: %s (errno=%d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)

static const struct sock_filter canonical_filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
#ifdef __x86_64__
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, __X32_SYSCALL_BIT, 0, 1),
#else
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
#endif
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

/* Child mode: runs inside a bound Host S0 session and exercises Direct Delegation. */
static int run_child(void)
{
    /* 1. Canonical arch seccomp filter must succeed idempotently locally. */
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(canonical_filter) / sizeof(canonical_filter[0])),
        .filter = (struct sock_filter *)canonical_filter,
    };
    CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0);

    /* Non-canonical filter must NOT be handled locally; server returns -EPERM. */
    struct sock_filter bad_filter[] = {
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog bad_prog = { .len = 1, .filter = bad_filter };
    CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &bad_prog) == -1 && errno == EPERM);

    /* 2. UKN_CREATE via UKN_DELEGATE_SESSION on FD 0 (mock /proc/unkernel). */
    struct ukn_config cfg = { UKN_VERSION, 8, 8, 0 };
    int sfd = ioctl(0, UKN_CREATE, &cfg);
    CHECK(sfd >= 3);
    CHECK(fcntl(sfd, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(sfd, F_SETFL, O_NONBLOCK) == 0);
    CHECK((fcntl(sfd, F_GETFL) & O_NONBLOCK) != 0);

    /* 3. Zero-hop local session_fops operations: poll, read(EAGAIN), UKN_MEMORY,
     *    UKN_SLOT_STATE, deprecated UKN_SET_WAITER (ENOTTY). */
    struct pollfd pfd = { .fd = sfd, .events = POLLIN };
    CHECK(poll(&pfd, 1, 0) == 0);
    struct ukn_request dummy_req;
    errno = 0;
    CHECK(read(sfd, &dummy_req, sizeof(dummy_req)) == -1 && errno == EAGAIN);

    struct ukn_memory mem = { 1, 1, 1 };
    CHECK(ioctl(sfd, UKN_MEMORY, &mem) == 0 && mem.pool_bytes == 0 && mem.private_bytes == 0);

    __u32 st = 3;
    CHECK(ioctl(sfd, UKN_SLOT_STATE, &st) == 0 && st == 0);

    __u32 dummy_w = 0;
    errno = 0;
    CHECK(ioctl(sfd, _IOW('U', 0x8c, __u32), &dummy_w) == -1 && errno == ENOTTY);

    /* 4. UKN_BIND_SLOT followed by FD swap before execveat MUST fail with -EACCES! */
    pid_t cpid = fork();
    CHECK(cpid >= 0);
    if (cpid == 0) {
        CHECK(setsid() >= 0);
        struct ukn_bind bind = {
            .slot = 2, .generation = 5,
            .streams = UKN_STREAM(0) | UKN_STREAM(1) | UKN_STREAM(2),
            .image_fd = 1, /* placeholder FD 1 */
        };
        CHECK(ioctl(sfd, UKN_BIND_SLOT, &bind) == 0);
        /* Slot 2 is now RESERVED (state == 1) on delegated session. */
        __u32 bst = 2;
        CHECK(ioctl(sfd, UKN_SLOT_STATE, &bst) == -1 && errno == EPERM);
        /* Attempt execveat on a DIFFERENT placeholder FD 2 (FD-swap attack!). */
        char *const argv[] = { "swap", NULL };
        char *const envp[] = { NULL };
        errno = 0;
        long rc = syscall(SYS_execveat, 2, "", argv, envp, AT_EMPTY_PATH);
        CHECK(rc == -1 && errno == EACCES);
        _exit(42);
    }
    int status = 0;
    CHECK(waitpid(cpid, &status, 0) == cpid && WIFEXITED(status) && WEXITSTATUS(status) == 42);

    /* After child exit, pending_handoff was rolled back cleanly (slot 2 -> state 0). */
    st = 2;
    CHECK(ioctl(sfd, UKN_SLOT_STATE, &st) == 0 && st == 0);

    /* 5. UKN_PROVIDE_EXEC triggers UKN_RESOLVE_EXEC on S0!
     *    Calling UKN_STAGE_EXEC with placeholder FD 1 asks S0 to resolve FD 1. */
    const char strings[] = "prog\0";
    struct ukn_stage_exec stage = {
        .task = 1, .id = 1, .strings = (__u64)(uintptr_t)strings,
        .slot = 0, .generation = 1, .fd = 1, .argc = 1, .envc = 0,
        .bytes = sizeof(strings),
    };
    /* S0 rejects FD 1 via UKN_PROVIDE_EXEC(-EACCES), which propagates back here! */
    errno = 0;
    CHECK(ioctl(sfd, UKN_STAGE_EXEC, &stage) == -1 && errno == EACCES);

    CHECK(ioctl(sfd, UKN_STOP) == 0);
    CHECK(close(sfd) == 0);
    _exit(0);
}

static struct ukn_request next_event(int session)
{
    struct pollfd p = { .fd = session, .events = POLLIN };
    struct ukn_request req;
    CHECK(poll(&p, 1, 5000) == 1 && (p.revents & POLLIN));
    CHECK(read(session, &req, sizeof(req)) == sizeof(req));
    return req;
}

static void pull_slot(int session, const struct ukn_request *req, struct ukn_slot *slot)
{
    if (!(req->flags & UKN_REQ_PULL))
        return;
    size_t meta = ukn_metadata_size(req);
    struct ukn_transfer x = {
        .id = req->id, .task = req->task, .call_id = req->call_id,
        .addr = (__u64)(uintptr_t)slot, .slot = req->slot, .generation = req->generation,
        .direction = UKN_PULL, .offset = 0,
        .len = req->input_len ? (UKN_PAGE_SIZE + req->input_len) : (uint32_t)meta,
    };
    CHECK(ioctl(session, UKN_TRANSFER, &x) == 0);
}

static void reply(int session, const struct ukn_request *req, __u32 action, __s64 result,
                  __u32 arg, __u32 gen)
{
    struct ukn_response resp = {
        .id = req->id, .result = result, .slot = req->slot,
        .action = action, .arg = arg, .generation = gen,
    };
    CHECK(write(session, &resp, sizeof(resp)) == sizeof(resp));
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--child"))
        return run_child();

    int control = open("/proc/unkernel", O_RDWR | O_CLOEXEC);
    CHECK(control >= 0);
    struct ukn_config cfg = { UKN_VERSION, 16, 16, 0 };
    int session = ioctl(control, UKN_CREATE, &cfg);
    CHECK(session >= 0);
    CHECK(close(control) == 0);

    int exe = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    CHECK(exe >= 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(setsid() >= 0);
        CHECK(close(0) == 0 && close(1) == 0 && close(2) == 0);
        CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(canonical_filter) / sizeof(canonical_filter[0])),
            .filter = (struct sock_filter *)canonical_filter,
        };
        CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0);
        struct ukn_bind bind = {
            .slot = 0, .generation = 1,
            .streams = UKN_STREAM(0) | UKN_STREAM(1) | UKN_STREAM(2),
            .image_fd = exe,
        };
        CHECK(ioctl(session, UKN_BIND_SLOT, &bind) == 0);
        CHECK(close(session) == 0);
        char *const args[] = { "ukn-relay-r2", "--child", NULL };
        char *const envp[] = { NULL };
        syscall(SYS_execveat, exe, "", args, envp, AT_EMPTY_PATH);
        _exit(127);
    }
    CHECK(close(exe) == 0);

    struct ukn_request req = next_event(session);
    CHECK(req.type == UKN_EXEC && req.slot == 0);

    int seen_delegate = 0, seen_resolve = 0, seen_fd_swap_eacces = 0;
    int delegated_fd = -1;
    int child_exited = 0, parent_exited = 0;
    static struct ukn_slot slot;

    while (!parent_exited) {
        req = next_event(session);
        if (req.type == UKN_EXIT) {
            if (req.slot == 0) {
                if (req.result != 0) fprintf(stderr, "child exit=0x%llx\n", (unsigned long long)req.result);
                CHECK(req.result == 0);
                parent_exited = 1;
            } else {
                CHECK(req.slot == 1 && WIFEXITED(req.result) && WEXITSTATUS(req.result) == 42);
                child_exited = 1;
            }
            continue;
        }
        if (req.type == UKN_CREATE_TASK) {
            CHECK(req.slot == 1);
            continue;
        }
        if (req.type == UKN_RESOLVE_EXEC) {
            CHECK(req.slot == 0 && req.nr == 1);
            seen_resolve++;
            /* Verify write() (UKN_RETURN) is rejected for UKN_RESOLVE_EXEC! */
            struct ukn_response bad = {
                .id = req.id, .result = 0, .slot = req.slot, .action = UKN_RETURN,
            };
            errno = 0;
            CHECK(write(session, &bad, sizeof(bad)) == -1 && errno == EPROTO);
            /* Answer via UKN_PROVIDE_EXEC(-EACCES). */
            struct ukn_provide_exec prov = {
                .task = req.task, .id = req.id, .slot = req.slot,
                .generation = req.generation, .fd = -EACCES,
            };
            CHECK(ioctl(session, UKN_PROVIDE_EXEC, &prov) == 0);
            continue;
        }
        if (req.type == UKN_SYSCALL) {
            pull_slot(session, &req, &slot);
            if (req.nr == SYS_prctl) {
                /* Only the non-canonical seccomp filter should reach S0. */
                reply(session, &req, UKN_RETURN, -EPERM, 0, 0);
            } else if (req.nr == SYS_ioctl) {
                __u32 cmd = (__u32)slot.args[1];
                /* ONLY UKN_CREATE may ever cross S0! All other UKN_* are zero-hop local! */
                CHECK(cmd == UKN_CREATE);
                CHECK(slot.config.version == UKN_VERSION && slot.config.task_limit == 8);
                seen_delegate++;
                reply(session, &req, UKN_DELEGATE_SESSION, 0, 0, 0);
                struct ukn_request hr = next_event(session);
                CHECK(hr.type == UKN_HOST_RESULT && hr.result >= 3);
                delegated_fd = (int)hr.result;
                reply(session, &hr, UKN_RETURN, delegated_fd, 0, 0);
            } else if (req.nr == SYS_close) {
                CHECK((int)slot.args[0] == delegated_fd && req.result == 1);
                reply(session, &req, UKN_CONTINUE_REPORT, 0, 0, 0);
                struct ukn_request hr = next_event(session);
                CHECK(hr.type == UKN_HOST_RESULT && hr.result == 0);
                reply(session, &hr, UKN_RETURN, 0, 0, 0);
            } else if (req.nr == SYS_clone || req.nr == SYS_clone3
#ifdef SYS_fork
                       || req.nr == SYS_fork
#endif
                       ) {
                reply(session, &req, UKN_CONTINUE_REPORT, 0, 1, 1);
                struct ukn_request hr = next_event(session);
                if (hr.type == UKN_CREATE_TASK) {
                    CHECK(hr.slot == 1);
                    hr = next_event(session);
                }
                CHECK(hr.type == UKN_HOST_RESULT && hr.result > 0);
                reply(session, &hr, UKN_RETURN, hr.result, 0, 0);
            } else if (req.nr == SYS_execveat) {
                /* snapshot_exec already rejected the FD-swap attack with -EACCES! */
                CHECK(req.result == -EACCES);
                seen_fd_swap_eacces++;
                reply(session, &req, UKN_RETURN, -EACCES, 0, 0);
            } else if (req.nr == SYS_write && slot.args[0] == 2) {
                fwrite(slot.data, 1, req.input_len, stderr);
                reply(session, &req, UKN_RETURN, (long)req.input_len, 0, 0);
            } else {
                reply(session, &req, UKN_RETURN, -ENOSYS, 0, 0);
            }
            continue;
        }
        CHECK(0);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(close(session) == 0);
    CHECK(seen_delegate == 1 && seen_resolve == 1 && seen_fd_swap_eacces == 1 && child_exited == 1);
    puts("PASS direct session delegation, zero-hop local fops, pending_handoff FD-swap & UKN_RESOLVE_EXEC");
    return 0;
}
