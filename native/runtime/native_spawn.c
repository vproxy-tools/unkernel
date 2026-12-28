/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "internal.h"
#include "uk_native.h"
#include "uk_pid1_bin.h"
#ifndef UK_SHARED_KWBOX
#include "uk_kwbox_bin.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __x86_64__
#define NATIVE_ARCH UKN_X86_64
#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT 0x40000000U
#endif
#elif defined(__aarch64__)
#define NATIVE_ARCH UKN_AARCH64
#else
#error Unsupported native host architecture
#endif

UK_STATIC_ASSERT(sizeof(struct ukn_request) == 56, "native request ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_response) == 40, "native response ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_config) == 16, "native session ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_transfer) == 56, "native transfer ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_bind) == 16, "native bind ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_sock) == 132, "native sock ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_wait) == 24, "native wait ABI");
UK_STATIC_ASSERT(offsetof(struct ukn_slot, msg.control) == 232, "native control ABI");
UK_STATIC_ASSERT(offsetof(struct ukn_slot, reserved) == 2280, "native reserved ABI");
UK_STATIC_ASSERT(offsetof(struct ukn_slot, data) == UKN_PAGE_SIZE, "native data ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_slot) == UKN_SLOT_SIZE, "native slot ABI");
UK_STATIC_ASSERT(UK_MAX_CPUS <= UKN_MAX_CPUS, "native vCPU limit");
UK_STATIC_ASSERT(sizeof(struct ukn_exec) == 72, "native exec ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_exec_input) == 40, "native exec input ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_stage_exec) == 48, "native staged image ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_provide_exec) == 32, "native provide exec ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_exchange) == 144, "native exchange ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_signal) == 24, "native signal ABI");

#define UKN_PREFETCH_SLOTS 4U

enum {
    PF_FREE = 0,
    PF_FILLING = 1,
    PF_READY = 2,
    PF_BORROWED = 3,
};

struct prefetch_buf {
    uk_atomic_i32_t state;
    int arena_backed;
    uint64_t req_id;
    uint32_t offset, len;
    uint8_t *buf;
    void * volatile arena_buf;
    uint8_t heap_data[UKN_SLOT_SIZE];
};

static inline void prefetch_release_atomic(struct prefetch_buf *pb)
{
    pb->req_id = 0;
    __atomic_store_n(&pb->state, PF_FREE, __ATOMIC_RELEASE);
}

struct launch_job {
    struct launch_job *next;
    struct ukn_exec exec;
    char *strings;
    uint32_t memfd_handle;
};

struct launch_record {
    struct launch_job *job;
};

struct pid1_takeover_hdr {
    uint32_t magic;
    uint32_t argc;
    uint32_t envc;
    uint32_t bytes;
    uint64_t work_id;
    uint64_t blocked;
    uint64_t ignored;
};

struct uk_native {
    int fd;
    char *library_path;
    int has_spawner;
    uint32_t host_pid_max;
    pthread_t reader, launcher, spawner;
    pthread_mutex_t lock;
    pthread_cond_t work;
    struct ukn_config config;
    struct launch_record *records;
    unsigned records_cap;
    struct launch_job *first, *last;
    struct ukn_request *queue;
    unsigned reader_limit, capacity, max_capacity;
    unsigned head, count;
    struct prefetch_buf *prefetch;
    struct ukn_ring_ctrl *ring_ctrl;
    int error;
    uk_atomic_i32_t stopping;
};

static uint32_t read_host_pid_max(void)
{
    int fd = open("/proc/sys/kernel/pid_max", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 32768U;
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 32768U;
    buf[n] = '\0';
    unsigned long val = 0;
    for (ssize_t i = 0; i < n && buf[i] >= '0' && buf[i] <= '9'; i++) {
        val = val * 10UL + (unsigned long)(buf[i] - '0');
        if (val > 4194304UL) {
            val = 4194304UL;
            break;
        }
    }
    if (val < 32768UL)
        val = 32768UL;
    return (uint32_t)val;
}

static int ensure_records_locked(struct uk_native *n, unsigned slot)
{
    if (slot < n->records_cap)
        return 0;
    unsigned new_cap = n->records_cap ? n->records_cap : 64;
    while (new_cap <= slot)
        new_cap *= 2;
    if (new_cap > n->config.task_limit)
        new_cap = n->config.task_limit;
    struct launch_record *grown = realloc(n->records, (size_t)new_cap * sizeof(*grown));
    if (!grown)
        return -ENOMEM;
    memset(grown + n->records_cap, 0,
           (size_t)(new_cap - n->records_cap) * sizeof(*grown));
    n->records = grown;
    n->records_cap = new_cap;
    return 0;
}

static void enqueue_locked(struct uk_native *n, const struct ukn_request *event)
{
    if (n->count == n->capacity) {
        if (n->capacity >= n->max_capacity) {
            n->error = -EOVERFLOW;
            return;
        }
        unsigned new_cap = n->capacity * 2;
        if (new_cap > n->max_capacity)
            new_cap = n->max_capacity;
        struct ukn_request *grown = malloc((size_t)new_cap * sizeof(*grown));
        if (!grown) {
            n->error = -ENOMEM;
            return;
        }
        unsigned first = n->capacity - n->head;
        if (first > n->count)
            first = n->count;
        memcpy(grown, n->queue + n->head, (size_t)first * sizeof(*grown));
        if (n->count > first)
            memcpy(grown + first, n->queue, (size_t)(n->count - first) * sizeof(*grown));
        free(n->queue);
        n->queue = grown;
        n->head = 0;
        n->capacity = new_cap;
    }
    n->queue[(n->head + n->count++) % n->capacity] = *event;
    if (n->ring_ctrl)
        uk_a_store_rel_u32(&n->ring_ctrl->legacy_pending, 1);
}

static int enqueue_and_notify(uk_vm_t *vm, const struct ukn_request *events, size_t n_events)
{
    struct uk_native *n = vm->native;
    int notify = !n->count;
    for (size_t i = 0; i < n_events; i++)
        enqueue_locked(n, &events[i]);
    int error = n->error;
    pthread_mutex_unlock(&n->lock);
    if (notify || error)
        uk_raise_irq_mask(vm, 1U << UKN_IRQ);
    return error;
}

static void *receive_events(void *arg)
{
    uk_vm_t *vm = arg;
    struct uk_native *n = vm->native;

    while (!uk_a_load_i32(&n->stopping)) {
        struct ukn_exchange ex;
        memset(&ex, 0, sizeof(ex));
        struct prefetch_buf *pb = NULL;

        pthread_mutex_lock(&n->lock);
        while (n->count >= n->reader_limit && !uk_a_load_i32(&n->stopping))
            pthread_cond_wait(&n->work, &n->lock);
        int stopping = uk_a_load_i32(&n->stopping);
        pthread_mutex_unlock(&n->lock);
        if (stopping)
            break;

        ex.flags = UKN_EX_RECV;
        for (unsigned i = 0; i < UKN_PREFETCH_SLOTS; i++) {
            if (uk_a_cas_i32(&n->prefetch[i].state, PF_FREE, PF_FILLING) == PF_FREE) {
                pb = &n->prefetch[i];
                void *ab = uk_a_load_ptr(&pb->arena_buf);
                if (ab) {
                    pb->buf = ab;
                    pb->arena_backed = 1;
                }
                break;
            }
        }
        if (pb) {
            ex.flags |= UKN_EX_PULL_INLINE;
            ex.pull_addr = (uintptr_t)pb->buf;
            ex.pull_cap = UKN_SLOT_SIZE;
        }

        int rc = ioctl(n->fd, UKN_EXCHANGE, &ex);
        if (rc < 0) {
            int err = errno;
            if (pb)
                prefetch_release_atomic(pb);
            if (err == EINTR)
                continue;
            break;
        }
        if (ex.out_flags & UKN_EX_STOPPED) {
            if (pb)
                prefetch_release_atomic(pb);
            break;
        }
        if (!(ex.out_flags & UKN_EX_GOT_REQ)) {
            if (pb)
                prefetch_release_atomic(pb);
            continue;
        }

        if (pb) {
            if (ex.out_flags & UKN_EX_PULLED) {
                pb->req_id = ex.req.id;
                pb->offset = ex.pull_offset;
                pb->len = ex.pull_len;
                __atomic_store_n(&pb->state, PF_READY, __ATOMIC_RELEASE);
            } else {
                prefetch_release_atomic(pb);
            }
        }

        pthread_mutex_lock(&n->lock);
        if (ex.req.slot >= n->config.task_limit ||
            (ex.req.type != UKN_DROP_MAP && !ex.req.generation)) {
            n->error = -EPROTO;
            pthread_mutex_unlock(&n->lock);
            uk_raise_irq_mask(vm, 1U << UKN_IRQ);
            break;
        }
        int notify = !n->count;
        enqueue_locked(n, &ex.req);
        int err = n->error;
        pthread_mutex_unlock(&n->lock);

        if (notify || err)
            uk_raise_irq_mask(vm, 1U << UKN_IRQ);
        if (err)
            break;
    }
    pthread_mutex_lock(&n->lock);
    if (!n->error)
        n->error = -EPIPE;
    if (n->ring_ctrl)
        uk_a_store_rel_u32(&n->ring_ctrl->legacy_pending, 1);
    pthread_mutex_unlock(&n->lock);
    if (!uk_a_load_i32(&n->stopping)) {
        vm_native_stop(vm);
        uk_raise_irq_mask(vm, 1U << UKN_IRQ);
    }
    vm_release(vm);
    return NULL;
}

static int move_fd_above(int fd, int min_fd)
{
    if (fd < 0 || fd >= min_fd)
        return fd;
    int moved = fcntl(fd, F_DUPFD_CLOEXEC, min_fd);
    int error = errno;
    close(fd);
    errno = error;
    return moved;
}

static int above_stdio(int fd)
{
    return move_fd_above(fd, STDERR_FILENO + 1);
}

static int close_inherited_n(const unsigned *keep_in, unsigned count)
{
    unsigned keep[4];
    for (unsigned i = 0; i < count; i++)
        keep[i] = keep_in[i];
    for (unsigned i = 0; i < count; i++) {
        for (unsigned j = i + 1; j < count; j++) {
            if (keep[j] < keep[i]) {
                unsigned tmp = keep[i];
                keep[i] = keep[j];
                keep[j] = tmp;
            }
        }
    }
    unsigned start = 0;
    for (unsigned i = 0; i < count; i++) {
        if (start < keep[i] && syscall(SYS_close_range, start, keep[i] - 1, 0))
            return -1;
        if (keep[i] == UINT_MAX)
            return 0;
        start = keep[i] + 1;
    }
    return syscall(SYS_close_range, start, UINT_MAX, 0);
}

static int drop_privileges(void)
{
    if (geteuid())
        return 0;
    gid_t gid = getgid() ? getgid() : 65534;
    uid_t uid = getuid() ? getuid() : 65534;
    return syscall(SYS_setgroups, 0, NULL) ||
           syscall(SYS_setresgid, gid, gid, gid) ||
           syscall(SYS_setresuid, uid, uid, uid);
}

static int inherit_signals_raw(uint64_t blocked, uint64_t ignored)
{
    struct {
        void (*handler)(int);
        unsigned long flags, restorer;
        uint64_t mask;
    } action = {0};
    uint64_t all = UINT64_MAX;
    if (syscall(SYS_rt_sigprocmask, SIG_SETMASK, &all, NULL, sizeof(all)))
        return -1;
    for (int sig = 1; sig <= 64; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP)
            continue;
        action.handler = ignored & (UINT64_C(1) << (sig - 1)) ? SIG_IGN : SIG_DFL;
        if (syscall(SYS_rt_sigaction, sig, &action, NULL, sizeof(action.mask)))
            return -1;
    }
    return syscall(SYS_rt_sigprocmask, SIG_SETMASK, &blocked, NULL, sizeof(blocked));
}

/* ---- U0 Level-0 Spawner Thread ---- */

struct anchor_entry {
    uint64_t pns_id;
    int ctrl_fd;
};

struct u0_child {
    pid_t outer_pid;
    uint64_t pns_id;
    uint32_t inner_pid;
};

struct spawner_state {
    struct anchor_entry *anchors;
    size_t n_anchors, cap_anchors;
    struct u0_child *children;
    size_t n_children, cap_children;
    pid_t *reap_pids;
    size_t n_reap, cap_reap;
};

static void spawner_track_child(struct spawner_state *st, pid_t outer_pid,
                                uint64_t pns_id, uint32_t inner_pid)
{
    if (outer_pid <= 0)
        return;
    if (st->n_children == st->cap_children) {
        size_t ncap = st->cap_children ? st->cap_children * 2 : 32;
        struct u0_child *g = realloc(st->children, ncap * sizeof(*g));
        if (!g)
            return;
        st->children = g;
        st->cap_children = ncap;
    }
    st->children[st->n_children].outer_pid = outer_pid;
    st->children[st->n_children].pns_id = pns_id;
    st->children[st->n_children].inner_pid = inner_pid;
    st->n_children++;
}

static int spawner_untrack_child(struct spawner_state *st, pid_t outer_pid)
{
    for (size_t i = 0; i < st->n_children; i++) {
        if (st->children[i].outer_pid == outer_pid) {
            st->children[i] = st->children[--st->n_children];
            return 1;
        }
    }
    return 0;
}

static int spawner_has_child(struct spawner_state *st, pid_t outer_pid)
{
    for (size_t i = 0; i < st->n_children; i++) {
        if (st->children[i].outer_pid == outer_pid)
            return 1;
    }
    return 0;
}

static void spawner_reap_pns_children(struct spawner_state *st, uint64_t pns_id, pid_t anchor_pid)
{
    size_t i = 0;
    while (i < st->n_children) {
        if (st->children[i].pns_id == pns_id && st->children[i].outer_pid != anchor_pid) {
            pid_t opid = st->children[i].outer_pid;
            while (waitpid(opid, NULL, 0) < 0 && errno == EINTR) {}
            st->children[i] = st->children[--st->n_children];
            continue;
        }
        i++;
    }
}

static void spawner_reap_slot(struct spawner_state *st, uint64_t pns_id, uint32_t inner_pid)
{
    size_t i = 0;
    while (i < st->n_children) {
        if (st->children[i].pns_id == pns_id && st->children[i].inner_pid == inner_pid) {
            pid_t opid = st->children[i].outer_pid;
            pid_t rc;
            do {
                rc = waitpid(opid, NULL, WNOHANG);
            } while (rc < 0 && errno == EINTR);
            if (rc != 0) {
                st->children[i] = st->children[--st->n_children];
                continue;
            }
        }
        i++;
    }
}

static int spawner_add_anchor(struct spawner_state *st, uint64_t pns_id, int fd)
{
    if (st->n_anchors == st->cap_anchors) {
        size_t ncap = st->cap_anchors ? st->cap_anchors * 2 : 16;
        struct anchor_entry *g = realloc(st->anchors, ncap * sizeof(*g));
        if (!g)
            return -ENOMEM;
        st->anchors = g;
        st->cap_anchors = ncap;
    }
    st->anchors[st->n_anchors].pns_id = pns_id;
    st->anchors[st->n_anchors].ctrl_fd = fd;
    st->n_anchors++;
    return 0;
}

static int spawner_find_anchor(struct spawner_state *st, uint64_t pns_id)
{
    for (size_t i = 0; i < st->n_anchors; i++) {
        if (st->anchors[i].pns_id == pns_id)
            return st->anchors[i].ctrl_fd;
    }
    return -1;
}

static void spawner_remove_anchor(struct spawner_state *st, uint64_t pns_id)
{
    for (size_t i = 0; i < st->n_anchors; i++) {
        if (st->anchors[i].pns_id == pns_id) {
            close(st->anchors[i].ctrl_fd);
            st->anchors[i] = st->anchors[--st->n_anchors];
            return;
        }
    }
}

static void spawner_add_reap(struct spawner_state *st, pid_t pid)
{
    if (pid <= 0 || !spawner_has_child(st, pid))
        return;
    pid_t rc;
    do {
        rc = waitpid(pid, NULL, WNOHANG);
    } while (rc < 0 && errno == EINTR);
    if (rc != 0) {
        spawner_untrack_child(st, pid);
        return;
    }
    if (st->n_reap == st->cap_reap) {
        size_t ncap = st->cap_reap ? st->cap_reap * 2 : 32;
        pid_t *g = realloc(st->reap_pids, ncap * sizeof(*g));
        if (!g)
            return;
        st->reap_pids = g;
        st->cap_reap = ncap;
    }
    st->reap_pids[st->n_reap++] = pid;
}

static void spawner_sweep_reaps(struct spawner_state *st, int blocking)
{
    size_t i = 0;
    while (i < st->n_reap) {
        pid_t pid = st->reap_pids[i];
        if (!spawner_has_child(st, pid)) {
            st->reap_pids[i] = st->reap_pids[--st->n_reap];
            continue;
        }
        pid_t rc;
        do {
            rc = waitpid(pid, NULL, blocking ? 0 : WNOHANG);
        } while (rc < 0 && errno == EINTR);
        if (rc != 0) {
            spawner_untrack_child(st, pid);
            st->reap_pids[i] = st->reap_pids[--st->n_reap];
        } else {
            i++;
        }
    }
}

static void spawner_complete(int sfd, uint64_t work_id, int err)
{
    struct ukn_spawn_done done = { .work_id = work_id, .error = err, .reserved = 0 };
    while (ioctl(sfd, UKN_SPAWN_COMPLETE, &done) < 0 && errno == EINTR) {}
}

static int spawner_run_anchor(struct uk_native *n, struct spawner_state *st,
                              struct ukn_spawn_task *task)
{
    int sp[2], sync_p[2], rep_p[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) < 0)
        return -errno;
    if (pipe2(sync_p, O_CLOEXEC) < 0) {
        int e = errno;
        close(sp[0]); close(sp[1]);
        return -e;
    }
    if (pipe2(rep_p, O_CLOEXEC) < 0) {
        int e = errno;
        close(sp[0]); close(sp[1]); close(sync_p[0]); close(sync_p[1]);
        return -e;
    }
    rep_p[1] = move_fd_above(rep_p[1], 4);
    sync_p[0] = move_fd_above(sync_p[0], 4);
    if (rep_p[1] < 0 || sync_p[0] < 0) {
        int e = errno;
        close(sp[0]); close(sp[1]);
        if (sync_p[0] >= 0) close(sync_p[0]);
        close(sync_p[1]);
        close(rep_p[0]);
        if (rep_p[1] >= 0) close(rep_p[1]);
        return -e;
    }

    long rc = ioctl(n->fd, UKN_SPAWN_ANCHOR, task);
    if (rc < 0) {
        int e = errno;
        close(sp[0]); close(sp[1]);
        close(sync_p[0]); close(sync_p[1]);
        close(rep_p[0]); close(rep_p[1]);
        return -e;
    }
    if (rc == 0) {
        /* Anchor child in new Level-1 pidns (PID 1). */
        close(sp[0]);
        close(sync_p[1]);
        close(rep_p[0]);
        char c;
        ssize_t rn;
        do {
            rn = read(sync_p[0], &c, 1);
        } while (rn < 0 && errno == EINTR);
        close(sync_p[0]);

        uint64_t magic = UKN_SETUP_PID1_FD;
        int p1fd = ioctl(n->fd, UKN_SPAWN_SETUP, &magic);
        if (p1fd < 0) {
            int e = errno;
            while (write(rep_p[1], &e, sizeof(e)) < 0 && errno == EINTR) {}
            _exit(127);
        }
        p1fd = move_fd_above(p1fd, 4);
        if (p1fd < 0 || (sp[1] != 3 && dup2(sp[1], 3) != 3)) {
            int e = errno;
            while (write(rep_p[1], &e, sizeof(e)) < 0 && errno == EINTR) {}
            _exit(127);
        }
        if (sp[1] != 3)
            close(sp[1]);
        else
            fcntl(3, F_SETFD, 0);

        unsigned keep[3] = { 3U, (unsigned)rep_p[1], (unsigned)p1fd };
        if ((setsid() < 0 && errno != EPERM) ||
            close_inherited_n(keep, 3) ||
            prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
            drop_privileges()) {
            int e = errno;
            while (write(rep_p[1], &e, sizeof(e)) < 0 && errno == EINTR) {}
            _exit(127);
        }
        char *argv[2] = { "uk-pid1", NULL };
        char *envp[1] = { NULL };
        syscall(SYS_execveat, p1fd, "", argv, envp, AT_EMPTY_PATH);
        int e = errno;
        while (write(rep_p[1], &e, sizeof(e)) < 0 && errno == EINTR) {}
        _exit(127);
    }

    /* Parent (U0 Spawner). */
    close(sp[1]);
    close(sync_p[0]);
    close(rep_p[1]);
    char go = 1;
    while (write(sync_p[1], &go, 1) < 0 && errno == EINTR) {}
    close(sync_p[1]);

    int child_err = 0;
    ssize_t got;
    do {
        got = read(rep_p[0], &child_err, sizeof(child_err));
    } while (got < 0 && errno == EINTR);
    close(rep_p[0]);

    if (got != 0) {
        int e = (got == (ssize_t)sizeof(child_err) && child_err > 0) ? child_err : EIO;
        close(sp[0]);
        while (waitpid((pid_t)rc, NULL, 0) < 0 && errno == EINTR) {}
        return -e;
    }
    if (spawner_add_anchor(st, task->pns_id, sp[0]) < 0) {
        close(sp[0]);
        kill((pid_t)rc, SIGKILL);
        while (waitpid((pid_t)rc, NULL, 0) < 0 && errno == EINTR) {}
        return -ENOMEM;
    }
    spawner_track_child(st, (pid_t)rc, task->pns_id, 1);
    return 0;
}

static int spawner_run_child(struct uk_native *n, struct spawner_state *st,
                             struct ukn_spawn_task *task, char *strings_buf)
{
    uint64_t total = (uint64_t)task->argc + (uint64_t)task->envc;
    char **argv = malloc((size_t)(total + 2) * sizeof(char *));
    if (!argv)
        return -ENOMEM;
    char *p = strings_buf;
    char *end = strings_buf + task->bytes;
    for (uint64_t i = 0; i < total; i++) {
        argv[i + (i >= task->argc)] = p;
        char *nul = memchr(p, 0, (size_t)(end - p));
        if (!nul) {
            free(argv);
            return -EINVAL;
        }
        p = nul + 1;
    }
    if (p != end) {
        free(argv);
        return -EINVAL;
    }
    argv[task->argc] = NULL;
    argv[total + 1] = NULL;

    int rep_p[2], sync_p[2] = { -1, -1 };
    int new_pidns = !!(task->flags & UKN_SPAWN_F_NEW_PIDNS);
    if (pipe2(rep_p, O_CLOEXEC) < 0) {
        int e = errno;
        free(argv);
        return -e;
    }
    rep_p[1] = above_stdio(rep_p[1]);
    if (rep_p[1] < 0) {
        int e = errno;
        close(rep_p[0]);
        free(argv);
        return -e;
    }
    if (new_pidns) {
        if (pipe2(sync_p, O_CLOEXEC) < 0) {
            int e = errno;
            close(rep_p[0]); close(rep_p[1]);
            free(argv);
            return -e;
        }
        sync_p[0] = above_stdio(sync_p[0]);
        if (sync_p[0] < 0) {
            int e = errno;
            close(sync_p[1]);
            close(rep_p[0]); close(rep_p[1]);
            free(argv);
            return -e;
        }
    }

    if (!new_pidns) {
        spawner_reap_slot(st, task->pns_id, task->target_pid);
        spawner_sweep_reaps(st, 0);
    }

    long rc = -1;
    int last_err = EEXIST;
    for (int attempt = 0; attempt < 40; attempt++) {
        rc = ioctl(n->fd, UKN_SPAWN_CHILD, task);
        if (rc >= 0)
            break;
        last_err = errno;
        if (last_err != EEXIST || new_pidns)
            break;
        /* A prior Host task owned by U0 at (pns_id, target_pid) (e.g. a
         * retiring Native->EMU process during rapid round-trip re-entry)
         * may be exiting or zombie waiting for U0 to reap it. Reap and retry. */
        spawner_reap_slot(st, task->pns_id, task->target_pid);
        spawner_sweep_reaps(st, 0);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 500000 };
        nanosleep(&ts, NULL);
    }
    if (rc < 0) {
        close(rep_p[0]); close(rep_p[1]);
        if (new_pidns) { close(sync_p[0]); close(sync_p[1]); }
        free(argv);
        return -last_err;
    }
    if (rc == 0) {
        /* Child launcher inside target Level-1 pidns with assigned Guest PID! */
        close(rep_p[0]);
        if (new_pidns) {
            close(sync_p[1]);
            char c;
            ssize_t rn;
            do {
                rn = read(sync_p[0], &c, 1);
            } while (rn < 0 && errno == EINTR);
            close(sync_p[0]);
        }

        struct sock_filter filter[] = {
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
        struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
            .filter = filter,
        };
        unsigned keep[2] = { (unsigned)n->fd, (unsigned)rep_p[1] };
        uint64_t wid = task->work_id;
        int exe_fd = -1;
        if ((setsid() < 0 && errno != EPERM) ||
            close_inherited_n(keep, 2) ||
            inherit_signals_raw(task->blocked, task->ignored) ||
            prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
            drop_privileges() ||
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) ||
            (exe_fd = ioctl(n->fd, UKN_SPAWN_SETUP, &wid)) < 0 ||
            close(n->fd) ||
            syscall(SYS_execveat, exe_fd, "", argv, argv + task->argc + 1, AT_EMPTY_PATH)) {
            int e = errno;
            while (write(rep_p[1], &e, sizeof(e)) < 0 && errno == EINTR) {}
        }
        _exit(127);
    }

    /* Parent (U0 Spawner). */
    free(argv);
    close(rep_p[1]);
    if (new_pidns) {
        close(sync_p[0]);
        char go = 1;
        while (write(sync_p[1], &go, 1) < 0 && errno == EINTR) {}
        close(sync_p[1]);
    }
    int child_err = 0;
    ssize_t got;
    do {
        got = read(rep_p[0], &child_err, sizeof(child_err));
    } while (got < 0 && errno == EINTR);
    close(rep_p[0]);

    if (got == 0) {
        spawner_track_child(st, (pid_t)rc, task->pns_id, task->target_pid);
        return 0;
    }
    int e = (got == (ssize_t)sizeof(child_err) && child_err > 0) ? child_err : EIO;
    while (waitpid((pid_t)rc, NULL, 0) < 0 && errno == EINTR) {}
    return -e;
}

static int spawner_run_takeover(struct uk_native *n, struct spawner_state *st,
                                struct ukn_spawn_task *task, const char *strings_buf)
{
    int ctrl_fd = spawner_find_anchor(st, task->pns_id);
    if (ctrl_fd < 0) {
        if (task->exe_fd >= 0)
            close(task->exe_fd);
        return -ESRCH;
    }
    int rep_p[2];
    if (pipe2(rep_p, O_CLOEXEC) < 0) {
        int e = errno;
        if (task->exe_fd >= 0)
            close(task->exe_fd);
        return -e;
    }

    struct pid1_takeover_hdr hdr = {
        .magic = UKN_PID1_MAGIC,
        .argc = task->argc,
        .envc = task->envc,
        .bytes = task->bytes,
        .work_id = task->work_id,
        .blocked = task->blocked,
        .ignored = task->ignored,
    };
    struct iovec iov = { .iov_base = &hdr, .iov_len = sizeof(hdr) };
    union {
        struct cmsghdr hdr;
        char buf[CMSG_SPACE(3 * sizeof(int))];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof(cbuf.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(3 * sizeof(int));
    int send_fds[3] = { task->exe_fd, rep_p[1], n->fd };
    memcpy(CMSG_DATA(cm), send_fds, sizeof(send_fds));

    ssize_t sn;
    do {
        sn = sendmsg(ctrl_fd, &msg, MSG_NOSIGNAL);
    } while (sn < 0 && errno == EINTR);
    int send_err = sn < 0 ? errno : 0;
    close(task->exe_fd);
    close(rep_p[1]);
    if (sn != (ssize_t)sizeof(hdr)) {
        close(rep_p[0]);
        return -(send_err ? send_err : EIO);
    }

    size_t off = 0;
    while (off < task->bytes) {
        ssize_t wn;
        do {
            wn = send(ctrl_fd, strings_buf + off, task->bytes - off, MSG_NOSIGNAL);
        } while (wn < 0 && errno == EINTR);
        if (wn <= 0) {
            int e = wn < 0 ? errno : EIO;
            close(rep_p[0]);
            return -e;
        }
        off += (size_t)wn;
    }

    int child_err = 0;
    ssize_t got;
    do {
        got = read(rep_p[0], &child_err, sizeof(child_err));
    } while (got < 0 && errno == EINTR);
    close(rep_p[0]);

    if (got == 0) {
        spawner_remove_anchor(st, task->pns_id);
        return 0;
    }
    return -((got == (ssize_t)sizeof(child_err) && child_err > 0) ? child_err : EIO);
}

static void *spawner_loop(void *arg)
{
    uk_vm_t *vm = arg;
    struct uk_native *n = vm->native;
    struct spawner_state st = {0};
    char *strings_buf = malloc(UKN_ARG_MAX);
    if (!strings_buf) {
        vm_release(vm);
        return NULL;
    }

    while (!uk_a_load_i32(&n->stopping)) {
        spawner_sweep_reaps(&st, 0);
        struct ukn_spawn_task task;
        memset(&task, 0, sizeof(task));
        task.strings_buf = (uintptr_t)strings_buf;
        task.strings_cap = UKN_ARG_MAX;

        int rc = ioctl(n->fd, UKN_SPAWN_NEXT, &task);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (task.op == UKN_SPAWN_OP_REAP) {
            if (task.pns_id) {
                spawner_remove_anchor(&st, task.pns_id);
                /* Reap all non-anchor children of this torn-down pidns FIRST:
                 * Linux zap_pid_ns_processes() blocks PID 1 exit until every
                 * child in the pidns has been reaped by its parent (U0). */
                spawner_reap_pns_children(&st, task.pns_id, task.reap_pid);
                if (task.reap_pid > 0 && spawner_has_child(&st, task.reap_pid)) {
                    while (waitpid(task.reap_pid, NULL, 0) < 0 && errno == EINTR) {}
                    spawner_untrack_child(&st, task.reap_pid);
                }
            } else if (task.reap_pid > 0) {
                spawner_add_reap(&st, task.reap_pid);
            }
            continue;
        }

        int err = 0;
        if (task.op == UKN_SPAWN_OP_ANCHOR) {
            err = spawner_run_anchor(n, &st, &task);
            if (!err)
                err = spawner_run_child(n, &st, &task, strings_buf);
        } else if (task.op == UKN_SPAWN_OP_CHILD) {
            err = spawner_run_child(n, &st, &task, strings_buf);
        } else if (task.op == UKN_SPAWN_OP_TAKEOVER) {
            err = spawner_run_takeover(n, &st, &task, strings_buf);
        } else {
            err = -EINVAL;
        }
        spawner_complete(n->fd, task.work_id, err);
    }

    for (size_t i = 0; i < st.n_anchors; i++)
        close(st.anchors[i].ctrl_fd);
    free(st.anchors);
    spawner_sweep_reaps(&st, 0);
    /* Reap non-PID-1 children before PID-1 anchors so zap_pid_ns_processes()
     * never blocks waiting on an unreaped child owned by U0. */
    for (size_t i = 0; i < st.n_children; i++) {
        if (st.children[i].inner_pid != 1)
            while (waitpid(st.children[i].outer_pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    for (size_t i = 0; i < st.n_children; i++) {
        if (st.children[i].inner_pid == 1)
            while (waitpid(st.children[i].outer_pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    free(st.children);
    free(st.reap_pids);
    free(strings_buf);
    vm_release(vm);
    return NULL;
}

/* Apply the ordered search path to the native exec copy only. A process
 * re-executing with its inherited environment already has this prefix. */
static int add_library_path(struct launch_job *job, const char *path)
{
    static const char key[] = "LD_LIBRARY_PATH=";
    const size_t k = sizeof(key) - 1, len = strlen(path);
    char *p = job->strings, *end = p + job->exec.bytes;
    uint64_t total = (uint64_t)job->exec.argc + job->exec.envc;
    for (uint64_t i = 0; i < total; i++) {
        char *nul = memchr(p, 0, (size_t)(end - p));
        if (!nul)
            return -EINVAL;
        if (i >= job->exec.argc && (size_t)(nul - p) >= k && !memcmp(p, key, k)) {
            p += k;
            if ((size_t)(nul - p) >= len && !memcmp(p, path, len) &&
                (!p[len] || p[len] == ':'))
                return 0;
            size_t extra = len + (p != nul);
            if (job->exec.bytes + extra > UKN_ARG_MAX)
                return -E2BIG;
            memmove(p + extra, p, (size_t)(end - p));
            memcpy(p, path, len);
            if (extra > len)
                p[len] = ':';
            job->exec.bytes += extra;
            return 0;
        }
        p = nul + 1;
    }
    if (p != end)
        return -EINVAL;
    if (job->exec.bytes + k + len + 1 > UKN_ARG_MAX ||
        total + 1 > UKN_ARG_MAX / sizeof(char *))
        return -E2BIG;
    memcpy(p, key, k);
    memcpy(p + k, path, len + 1);
    job->exec.bytes += k + len + 1;
    job->exec.envc++;
    return 0;
}

static int stage_exec(struct uk_native *n, const struct launch_job *job, int fd)
{
    struct ukn_stage_exec stage = {
        .task = job->exec.replace.task,
        .id = job->exec.replace.id,
        .strings = (uintptr_t)job->strings,
        .slot = job->exec.slot,
        .generation = job->exec.generation,
        .fd = fd,
        .argc = job->exec.argc,
        .envc = job->exec.envc,
        .bytes = job->exec.bytes,
    };
    return ioctl(n->fd, UKN_STAGE_EXEC, &stage) < 0 ? -errno : 0;
}

static int start_child_flat(struct uk_native *n, int exe, const struct launch_job *job)
{
    struct ukn_launch_native ln = {
        .guest_pidns_id = job->exec.launch.guest_pidns_id,
        .strings = (uintptr_t)job->strings,
        .blocked = job->exec.launch.blocked,
        .ignored = job->exec.launch.ignored,
        .slot = job->exec.slot,
        .generation = job->exec.generation,
        .streams = job->exec.launch.streams,
        .target_pid = job->exec.launch.target_pid,
        .argc = job->exec.argc,
        .envc = job->exec.envc,
        .bytes = job->exec.bytes,
        .exe_fd = exe,
    };
    int rc;
    do {
        rc = ioctl(n->fd, UKN_LAUNCH_NATIVE, &ln);
    } while (rc < 0 && errno == EINTR);
    return rc < 0 ? -errno : 0;
}

static void *launch_jobs(void *arg)
{
    uk_vm_t *vm = arg;
    struct uk_native *n = vm->native;
    pthread_mutex_lock(&n->lock);
    while (!uk_a_load_i32(&n->stopping)) {
        if (!n->first) {
            pthread_cond_wait(&n->work, &n->lock);
            continue;
        }
        struct launch_job *job = n->first;
        n->first = job->next;
        if (!n->first)
            n->last = NULL;
        if (job->exec.kind != UKN_EXEC_RESOLVE)
            n->records[job->exec.slot].job = NULL;
        pthread_mutex_unlock(&n->lock);
        if (job->exec.kind == UKN_EXEC_RESOLVE) {
            int fd = job->exec.token ? vm_native_resolve_fd(vm, job->exec.token)
                                     : -(int)job->exec.replace.nr;
            struct ukn_provide_exec prov = {
                .task = job->exec.replace.task,
                .id = job->exec.replace.id,
                .slot = job->exec.slot,
                .generation = job->exec.generation,
                .fd = fd,
            };
            (void)ioctl(n->fd, UKN_PROVIDE_EXEC, &prov);
            if (fd >= 0)
                close(fd);
            free(job);
            pthread_mutex_lock(&n->lock);
            continue;
        }
        int replacing = job->exec.kind == UKN_EXEC_REPLACE;
        struct ukn_request event = {
            .slot = job->exec.slot,
            .generation = job->exec.generation,
        };
        if (replacing) {
            event.type = UKN_STAGED;
            event.task = job->exec.replace.task;
            event.id = job->exec.replace.id;
            event.arch = job->exec.replace.arch;
            event.nr = job->exec.replace.nr;
        }
        int fd = -1, rc;
        if (!replacing && job->exec.token == UKN_TOKEN_KWBOX && !job->memfd_handle) {
            rc = start_child_flat(n, UKN_LAUNCH_KWBOX, job);
        } else if (job->memfd_handle) {
            int h = (int)job->memfd_handle;
            rc = replacing ? stage_exec(n, job, h) : start_child_flat(n, h, job);
        } else {
            fd = vm_native_exec_fd(vm, job->exec.token);
            rc = fd;
            if (fd >= 0) {
                rc = replacing ? stage_exec(n, job, fd) : start_child_flat(n, fd, job);
                close(fd);
            }
        }
        free(job);
        if (rc || replacing) {
            if (!replacing)
                event.type = UKN_LAUNCH_FAILED;
            event.result = rc;
            pthread_mutex_lock(&n->lock);
            enqueue_and_notify(vm, &event, 1);
        }
        pthread_mutex_lock(&n->lock);
    }
    pthread_mutex_unlock(&n->lock);
    vm_release(vm);
    return NULL;
}

static int submit_exec(struct uk_native *n, uk_arena_t *arena, uint64_t gpa,
                       uint64_t size, uint64_t image_len)
{
    struct ukn_exec e;
    if (size != sizeof(e))
        return -EINVAL;
    if (!validate_rw_range(arena, gpa, size))
        return -EFAULT;
    memcpy(&e, arena->base + gpa, size);
    int replacing = e.kind == UKN_EXEC_REPLACE;
    int resolving = e.kind == UKN_EXEC_RESOLVE;
    if (e.kind != UKN_EXEC_LAUNCH && !replacing && !resolving)
        return -EINVAL;
    if (resolving) {
        if (image_len || !e.generation || e.slot >= n->config.task_limit ||
            !e.replace.task || !e.replace.id || e.argc || e.envc || e.bytes)
            return -EINVAL;
        struct launch_job *job = calloc(1, sizeof(*job));
        if (!job)
            return -ENOMEM;
        job->exec = e;
        pthread_mutex_lock(&n->lock);
        if (uk_a_load_i32(&n->stopping)) {
            pthread_mutex_unlock(&n->lock);
            free(job);
            return -ESHUTDOWN;
        }
        if (n->last)
            n->last->next = job;
        else
            n->first = job;
        n->last = job;
        pthread_cond_broadcast(&n->work);
        pthread_mutex_unlock(&n->lock);
        return 0;
    }
    if (replacing) {
        if (!e.replace.task || !e.replace.id || !e.token ||
            e.replace.arch != NATIVE_ARCH ||
            (e.replace.nr != SYS_execve && e.replace.nr != SYS_execveat))
            return -EINVAL;
    } else if (!e.token || (e.launch.streams & ~UKN_STREAMS_MASK) ||
               !e.launch.target_pid || !e.launch.guest_pidns_id) {
        return -EINVAL;
    }
    uint64_t count = (uint64_t)e.argc + e.envc;
    if (!e.generation || e.slot >= n->config.task_limit || !e.argc ||
        count > e.bytes || e.bytes > UKN_ARG_MAX || count > UKN_ARG_MAX / sizeof(char *))
        return -EINVAL;
    if (!validate_rw_range(arena, e.strings_gpa, e.bytes))
        return -EFAULT;
    uint32_t memfd_handle = 0;
    if (image_len) {
        if (image_len > UKN_MEMFD_MAX_SIZE)
            return -E2BIG;
        uint64_t n_pages = (image_len + UKN_PAGE_SIZE - 1) / UKN_PAGE_SIZE;
        uint64_t list_bytes = n_pages * sizeof(uint64_t);
        if (!validate_rw_range(arena, e.token, list_bytes))
            return -EFAULT;
        uint8_t *img_buf = malloc((size_t)image_len);
        if (!img_buf)
            return -ENOMEM;
        const uint64_t *gpas = (const uint64_t *)(arena->base + e.token);
        uint64_t off = 0;
        for (uint64_t i = 0; i < n_pages; i++) {
            uint64_t pg = gpas[i];
            uint64_t step = image_len - off;
            if (step > UKN_PAGE_SIZE)
                step = UKN_PAGE_SIZE;
            if (!validate_rw_range(arena, pg, step)) {
                free(img_buf);
                return -EFAULT;
            }
            memcpy(img_buf + off, arena->base + pg, (size_t)step);
            off += step;
        }
        struct ukn_stage_memfd sm = {
            .addr = (uintptr_t)img_buf,
            .len = (uint32_t)image_len,
            .flags = 0,
            .handle = 0,
            .reserved = 0,
        };
        int mrc;
        do {
            mrc = ioctl(n->fd, UKN_STAGE_MEMFD, &sm);
        } while (mrc < 0 && errno == EINTR);
        int merr = mrc < 0 ? errno : 0;
        free(img_buf);
        if (mrc < 0)
            return -merr;
        memfd_handle = sm.handle;
    }
    size_t extra = n->library_path ? sizeof("LD_LIBRARY_PATH=") + strlen(n->library_path) : 0;
    struct launch_job *job = calloc(1, sizeof(*job) + e.bytes + extra);
    if (!job) {
        if (memfd_handle) {
            struct ukn_stage_memfd drop = { .flags = UKN_MEMFD_F_DROP, .handle = memfd_handle };
            (void)ioctl(n->fd, UKN_STAGE_MEMFD, &drop);
        }
        return -ENOMEM;
    }
    job->exec = e;
    job->strings = (char *)(job + 1);
    job->memfd_handle = memfd_handle;
    memcpy(job->strings, arena->base + e.strings_gpa, e.bytes);

    pthread_mutex_lock(&n->lock);
    int rerr = n->library_path ? add_library_path(job, n->library_path) : 0;
    if (!rerr)
        rerr = ensure_records_locked(n, e.slot);
    if (rerr) {
        pthread_mutex_unlock(&n->lock);
        if (memfd_handle) {
            struct ukn_stage_memfd drop = { .flags = UKN_MEMFD_F_DROP, .handle = memfd_handle };
            (void)ioctl(n->fd, UKN_STAGE_MEMFD, &drop);
        }
        free(job);
        return rerr;
    }
    struct launch_record *record = &n->records[e.slot];
    if (record->job || uk_a_load_i32(&n->stopping)) {
        pthread_mutex_unlock(&n->lock);
        if (memfd_handle) {
            struct ukn_stage_memfd drop = { .flags = UKN_MEMFD_F_DROP, .handle = memfd_handle };
            (void)ioctl(n->fd, UKN_STAGE_MEMFD, &drop);
        }
        free(job);
        return -EBUSY;
    }
    record->job = job;
    if (n->last)
        n->last->next = job;
    else
        n->first = job;
    n->last = job;
    pthread_cond_broadcast(&n->work);
    pthread_mutex_unlock(&n->lock);
    return 0;
}

int64_t vm_native_call(uk_vm_t *vm, uint32_t cpu, const struct uk_yield_req *req)
{
    struct uk_native *n = vm->native;
    uk_arena_t *arena = vm->arena;
    uint64_t gpa = req->basic.a0;
    if (!n)
        return -ENODEV;
    if (req->kind == UK_YIELD_NATIVE_CONFIG) {
        if (gpa != UKN_VERSION || req->basic.a1 != UKN_SLOT_SIZE ||
            req->basic.a2 != vm->nr_cpus)
            return -EPROTO;
        return n->config.task_limit;
    }
    if (req->kind == UK_YIELD_NATIVE_PID_MAX)
        return (int64_t)n->host_pid_max;
    if (req->kind == UK_YIELD_NATIVE_TRANSFER) {
        struct ukn_transfer xfer;
        (void)cpu;
        if (req->basic.a1 || req->basic.a2 ||
            !validate_rw_range(arena, gpa, sizeof(xfer)))
            return -EFAULT;
        memcpy(&xfer, arena->base + gpa, sizeof(xfer));
        if (xfer.reserved || xfer.len > UKN_DATA_SIZE ||
            xfer.offset > UKN_SLOT_SIZE || xfer.len > UKN_SLOT_SIZE - xfer.offset)
            return -EINVAL;
        if (xfer.len) {
            if (!validate_rw_range(arena, xfer.addr, xfer.len))
                return -EFAULT;
            xfer.addr = (uintptr_t)(arena->base + xfer.addr);
        } else {
            xfer.addr = 0;
        }
        return ioctl(n->fd, UKN_TRANSFER, &xfer) ? -errno : 0;
    }
    if (req->kind == UK_YIELD_NATIVE_SIGNAL) {
        uint32_t sig = (uint32_t)(req->basic.a1 & 0xffffffffULL);
        int32_t sender_pid = (int32_t)(req->basic.a1 >> 32);
        if (!gpa || sig > 64 || (req->basic.a2 & ~UKN_SIGNAL_FORCE))
            return -EINVAL;
        struct ukn_signal signal = {
            .task = gpa,
            .sig = sig,
            .flags = (uint32_t)req->basic.a2,
            .sender_pid = sender_pid,
            .reserved = 0,
        };
        return ioctl(n->fd, UKN_SIGNAL, &signal) ? -errno : 0;
    }
    if (req->kind == UK_YIELD_NATIVE_EXEC)
        return submit_exec(n, arena, gpa, req->basic.a1, req->basic.a2);
    if (req->kind == UK_YIELD_NATIVE_RECV) {
        if (!validate_rw_range(arena, gpa, sizeof(struct ukn_request)))
            return -EFAULT;
        pthread_mutex_lock(&n->lock);
        int rc = n->error;
        if (n->count) {
            memcpy(arena->base + gpa, &n->queue[n->head], sizeof(struct ukn_request));
            n->head = (n->head + 1) % n->capacity;
            n->count--;
            if (!n->count && n->ring_ctrl)
                uk_a_store_rel_u32(&n->ring_ctrl->legacy_pending, 0);
            if (n->count == n->reader_limit - 1)
                pthread_cond_broadcast(&n->work);
            rc = 0;
        } else if (!rc) {
            if (n->ring_ctrl)
                uk_a_store_rel_u32(&n->ring_ctrl->legacy_pending, 0);
            rc = -EAGAIN;
        }
        pthread_mutex_unlock(&n->lock);
        return rc;
    }
    if (req->kind == UK_YIELD_NATIVE_REG_RING) {
        uint64_t bytes = req->basic.a1;
        uint64_t irq_gpa = uk_irq_word_offset(vm);
        if (req->basic.a2 || bytes != UKN_RING_TOTAL_SIZE || !irq_gpa ||
            !(vm->cfg_flags & UK_CFG_FLAG_C_IDLE_WAIT) ||
            (gpa & (UKN_PAGE_SIZE - 1)) ||
            !validate_rw_range(arena, gpa, bytes))
            return -EINVAL;
        struct ukn_ring_config cfg = {
            .ring_addr = (uintptr_t)(arena->base + gpa),
            .ring_bytes = bytes,
            .irq_word_addr = (uintptr_t)(arena->base + irq_gpa),
            .irq_mask = 1U << UKN_IRQ,
            .flags = 0,
        };
        if (ioctl(n->fd, UKN_REGISTER_RING, &cfg) < 0)
            return -errno;
        struct ukn_ring_ctrl *rc = (struct ukn_ring_ctrl *)(arena->base + gpa);
        pthread_mutex_lock(&n->lock);
        n->ring_ctrl = rc;
        if (n->count)
            uk_a_store_rel_u32(&rc->legacy_pending, 1);
        pthread_mutex_unlock(&n->lock);
        vm->native_ring_fd = n->fd;
        uk_a_xchg_ptr((void * volatile *)&vm->native_ring_ctrl, rc);
        return 0;
    }
    if (req->kind == UK_YIELD_NATIVE_RING_WAKE) {
        if (gpa >= UKN_RING_SLOTS || req->basic.a1 || req->basic.a2)
            return -EINVAL;
        uint32_t slot = (uint32_t)gpa;
        int rc;
        do {
            rc = ioctl(n->fd, UKN_RING_COMMIT, &slot);
        } while (rc < 0 && errno == EINTR);
        return rc < 0 ? -errno : 0;
    }
    if (req->kind == UK_YIELD_NATIVE_REG_POOL) {
        uint64_t count = req->basic.a1;
        if (!count || count > UKN_PREFETCH_SLOTS || req->basic.a2 ||
            !validate_rw_range(arena, gpa, count * sizeof(uint64_t)))
            return -EINVAL;
        uint64_t gpas[UKN_PREFETCH_SLOTS];
        memcpy(gpas, arena->base + gpa, (size_t)(count * sizeof(uint64_t)));
        for (unsigned i = 0; i < count; i++) {
            if (!validate_rw_range(arena, gpas[i], UKN_SLOT_SIZE))
                return -EFAULT;
        }
        for (unsigned i = 0; i < count; i++)
            uk_a_xchg_ptr(&n->prefetch[i].arena_buf, arena->base + gpas[i]);
        return (int64_t)count;
    }
    if (req->kind == UK_YIELD_NATIVE_TAKE_FRAME) {
        uint64_t req_id = req->basic.a0;
        uint64_t frame_gpa = req->basic.a1;
        uint64_t meta_len = req->basic.a2;
        if (meta_len == UKN_TAKE_RELEASE) {
            if (req_id || frame_gpa >= UKN_PREFETCH_SLOTS)
                return -EINVAL;
            struct prefetch_buf *pb = &n->prefetch[frame_gpa];
            if (uk_a_load_acq_i32(&pb->state) == PF_BORROWED)
                prefetch_release_atomic(pb);
            return 0;
        }
        if (!req_id)
            return -EINVAL;
        if (meta_len == UKN_TAKE_ZERO_COPY) {
            if (frame_gpa)
                return -EINVAL;
            for (unsigned i = 0; i < UKN_PREFETCH_SLOTS; i++) {
                struct prefetch_buf *pb = &n->prefetch[i];
                if (uk_a_load_acq_i32(&pb->state) == PF_READY && pb->req_id == req_id) {
                    if (!pb->arena_backed)
                        return -ENOENT;
                    uint32_t off = pb->offset, len = pb->len;
                    pb->req_id = 0;
                    __atomic_store_n(&pb->state, PF_BORROWED, __ATOMIC_RELEASE);
                    return (int64_t)(UINT64_C(1) << 48) |
                           ((int64_t)i << 52) |
                           ((int64_t)off << 32) | (int64_t)len;
                }
            }
            return -ENOENT;
        }
        if (frame_gpa && (!validate_rw_range(arena, frame_gpa, UKN_SLOT_SIZE) ||
                          meta_len > UKN_PAGE_SIZE))
            return -EFAULT;
        for (unsigned i = 0; i < UKN_PREFETCH_SLOTS; i++) {
            struct prefetch_buf *pb = &n->prefetch[i];
            if (uk_a_load_acq_i32(&pb->state) == PF_READY && pb->req_id == req_id) {
                int64_t ret = 0;
                if (frame_gpa) {
                    uint8_t *dst = arena->base + frame_gpa;
                    if (pb->offset == UKN_PAGE_SIZE) {
                        memcpy(dst + UKN_PAGE_SIZE, pb->buf + UKN_PAGE_SIZE, pb->len);
                    } else if (pb->len <= UKN_PAGE_SIZE) {
                        memcpy(dst, pb->buf, pb->len);
                    } else {
                        size_t m = meta_len ? (size_t)meta_len : UKN_PAGE_SIZE;
                        memcpy(dst, pb->buf, m);
                        memcpy(dst + UKN_PAGE_SIZE, pb->buf + UKN_PAGE_SIZE,
                               pb->len - UKN_PAGE_SIZE);
                    }
                    ret = (int64_t)(UINT64_C(1) << 48) |
                          ((int64_t)pb->offset << 32) | (int64_t)pb->len;
                }
                prefetch_release_atomic(pb);
                return ret;
            }
        }
        return -ENOENT;
    }
    if (req->kind == UK_YIELD_NATIVE_REPLY) {
        struct ukn_reply_arg rarg;
        if (req->basic.a1 || req->basic.a2 ||
            !validate_rw_range(arena, gpa, sizeof(rarg)))
            return -EFAULT;
        memcpy(&rarg, arena->base + gpa, sizeof(rarg));
        int has_push = rarg.push_gpa != 0;
        if (has_push) {
            if (rarg.push_len > UKN_SLOT_SIZE || rarg.push_offset > UKN_SLOT_SIZE ||
                rarg.push_len > UKN_SLOT_SIZE - rarg.push_offset ||
                (rarg.push_len && !validate_rw_range(arena, rarg.push_gpa, rarg.push_len)))
                return -EFAULT;
        }
        struct ukn_exchange ex;
        memset(&ex, 0, sizeof(ex));
        ex.flags = UKN_EX_REPLY | (has_push ? UKN_EX_PUSH_DATA : 0);
        ex.resp = rarg.resp;
        if (has_push) {
            ex.push_addr = rarg.push_len ? (uintptr_t)(arena->base + rarg.push_gpa) : 0;
            ex.push_offset = rarg.push_offset;
            ex.push_len = rarg.push_len;
        }
        int rc;
        do {
            rc = ioctl(n->fd, UKN_EXCHANGE, &ex);
        } while (rc < 0 && errno == EINTR);
        if (rarg.flags & UKN_REPLY_POOL_VALID) {
            unsigned idx = (rarg.flags >> UKN_REPLY_POOL_SHIFT) & UKN_REPLY_POOL_MASK;
            if (idx < UKN_PREFETCH_SLOTS &&
                uk_a_load_acq_i32(&n->prefetch[idx].state) == PF_BORROWED)
                prefetch_release_atomic(&n->prefetch[idx]);
        }
        return rc < 0 ? -errno : 0;
    }
    if (req->kind == UK_YIELD_NATIVE_STAGE_MMAP) {
        struct uk_native_mmap_arg arg;
        if (req->basic.a1 || req->basic.a2 ||
            !validate_rw_range(arena, gpa, sizeof(arg)))
            return -EFAULT;
        memcpy(&arg, arena->base + gpa, sizeof(arg));
        if (arg.flags & (UKN_MMAP_F_RING | UKN_MMAP_F_LINEAR)) {
            uint64_t span = arg.ring_size;
            if (arg.flags & UKN_MMAP_F_RING)
                span += 2ULL * UKN_PAGE_SIZE;
            if (!arg.ring_size || ((arg.token | arg.ring_size) & (UKN_PAGE_SIZE - 1)) ||
                !validate_rw_range(arena, arg.token, span))
                return -EINVAL;
            struct ukn_stage_ring ring = {
                .task = arg.task, .id = arg.id, .slot = arg.slot, .generation = arg.generation,
                .positions = (uintptr_t)(arena->base + arg.token),
                .ring_size = arg.ring_size, .flags = arg.flags,
            };
            int rc;
            do {
                rc = ioctl(n->fd, UKN_STAGE_RING, &ring);
            } while (rc < 0 && errno == EINTR);
            return rc < 0 ? -errno : 0;
        }
        int fd = vm_native_mmap_fd(vm, arg.token, !(arg.flags & UKN_MMAP_F_NOEXEC),
                                   !!(arg.flags & UKN_MMAP_F_SHARED_WRITE));
        if (fd < 0)
            return fd;
        struct ukn_stage_mmap sm = {
            .task = arg.task,
            .id = arg.id,
            .slot = arg.slot,
            .generation = arg.generation,
            .fd = fd,
            .flags = arg.flags,
        };
        int rc;
        do {
            rc = ioctl(n->fd, UKN_STAGE_MMAP, &sm);
        } while (rc < 0 && errno == EINTR);
        int err = rc < 0 ? -errno : 0;
        close(fd);
        return err;
    }
    struct ukn_response response;
    if (!validate_rw_range(arena, gpa, sizeof(response)))
        return -EFAULT;
    memcpy(&response, arena->base + gpa, sizeof(response));
    struct ukn_exchange ex;
    memset(&ex, 0, sizeof(ex));
    ex.flags = UKN_EX_REPLY;
    ex.resp = response;
    int rc;
    do {
        rc = ioctl(n->fd, UKN_EXCHANGE, &ex);
    } while (rc < 0 && errno == EINTR);
    return rc < 0 ? -errno : 0;
}

void vm_native_stop(uk_vm_t *vm)
{
    struct uk_native *n = vm->native;
    if (n && !uk_a_xchg_i32(&n->stopping, 1)) {
        pthread_mutex_lock(&n->lock);
        pthread_cond_broadcast(&n->work);
        pthread_mutex_unlock(&n->lock);
        while (ioctl(n->fd, UKN_STOP) < 0 && errno == EINTR) {}
    }
}

void vm_native_join(uk_vm_t *vm)
{
    struct uk_native *n = vm->native;
    if (n) {
        if (n->has_spawner) {
            if (pthread_equal(n->spawner, pthread_self()))
                pthread_detach(n->spawner);
            else
                pthread_join(n->spawner, NULL);
        }
        if (pthread_equal(n->launcher, pthread_self()))
            pthread_detach(n->launcher);
        else
            pthread_join(n->launcher, NULL);
        if (pthread_equal(n->reader, pthread_self()))
            pthread_detach(n->reader);
        else
            pthread_join(n->reader, NULL);
    }
}

void vm_native_free(uk_vm_t *vm)
{
    struct uk_native *n = vm->native;
    if (!n)
        return;
    for (unsigned i = 0; n->records && i < n->records_cap; i++)
        free(n->records[i].job);
    pthread_cond_destroy(&n->work);
    close(n->fd);
    pthread_mutex_destroy(&n->lock);
    free(n->library_path);
    free(n->prefetch);
    free(n->records);
    free(n->queue);
    free(n);
}

static unsigned native_limit(const char *name, unsigned fallback, unsigned max)
{
    const char *s = getenv(name);
    if (!s)
        return fallback;
    unsigned value = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return 0;
        value = value * 10 + (*s - '0');
        if (value > max)
            return 0;
    }
    return value;
}

static int open_session(uk_vm_t *vm)
{
    if (vm->native || vm->vcpus[0].ctx.started || vm->state != UK_STATE_IDLE ||
        vm->stop_requested)
        return -EBUSY;
    if (!(vm->image_flags & UK_IMG_FLAG_NATIVE))
        return -EOPNOTSUPP;
    struct ukn_config config = {
        .version = UKN_VERSION,
        .task_limit = native_limit("UK_NATIVE_TASK_LIMIT", 4096, UKN_MAX_TASKS),
    };
    config.queue_limit = native_limit("UK_NATIVE_QUEUE_LIMIT", config.task_limit,
                                      config.task_limit);
    if (!config.task_limit || !config.queue_limit)
        return -EINVAL;
    int control = open("/proc/unkernel", O_RDWR | O_CLOEXEC);
    if (control < 0)
        return -errno;
    int fd = above_stdio(ioctl(control, UKN_CREATE, &config));
    int error = errno;
    close(control);
    if (fd < 0)
        return -error;

    /* Upload embedded static uk-pid1 ELF if this is the root session (returns 1).
     * Delegated nested sessions share root->pid1_image & U0's Spawner (returns 0). */
    struct ukn_pid1_image p1 = {
        .addr = (uintptr_t)uk_pid1_elf,
        .len = (uint32_t)uk_pid1_elf_len,
        .reserved = 0,
    };
    int is_root = ioctl(fd, UKN_SET_PID1_IMAGE, &p1);
    if (is_root < 0) {
        error = errno;
        close(fd);
        return -error;
    }

    struct ukn_pid1_image kw = {0};
#ifdef UK_SHARED_KWBOX
    kw.addr = (uintptr_t)vm_shared_kwbox(&kw.len);
#else
    kw.addr = (uintptr_t)uk_kwbox_elf;
    kw.len = (uint32_t)uk_kwbox_elf_len;
#endif
    if (ioctl(fd, UKN_SET_KWBOX_IMAGE, &kw) < 0) {
        error = errno;
        close(fd);
        return -error;
    }

    struct uk_native *n = calloc(1, sizeof(*n));
    if (!n) {
        close(fd);
        return -ENOMEM;
    }
    n->fd = fd;
    n->host_pid_max = read_host_pid_max();
    error = pthread_mutex_init(&n->lock, NULL);
    if (error) {
        close(fd);
        free(n);
        return -error;
    }
    error = pthread_cond_init(&n->work, NULL);
    if (error) {
        pthread_mutex_destroy(&n->lock);
        close(fd);
        free(n);
        return -error;
    }
    vm->native = n;
    n->config = config;
    n->reader_limit = 4 * config.task_limit;
    n->max_capacity = n->reader_limit + config.task_limit;
    n->records_cap = config.task_limit < 64 ? config.task_limit : 64;
    n->capacity = n->max_capacity < 256 ? n->max_capacity : 256;
    n->records = calloc(n->records_cap, sizeof(*n->records));
    n->queue = calloc(n->capacity, sizeof(*n->queue));
    n->prefetch = calloc(UKN_PREFETCH_SLOTS, sizeof(*n->prefetch));
    if (!n->records || !n->queue || !n->prefetch) {
        vm_native_free(vm);
        vm->native = NULL;
        return -ENOMEM;
    }
    for (unsigned i = 0; i < UKN_PREFETCH_SLOTS; i++)
        n->prefetch[i].buf = n->prefetch[i].heap_data;
    uk_a_inc_i32(&vm->refs);
    error = pthread_create(&n->reader, NULL, receive_events, vm);
    if (error) {
        vm_release(vm);
        goto fail;
    }
    uk_a_inc_i32(&vm->refs);
    error = pthread_create(&n->launcher, NULL, launch_jobs, vm);
    if (error) {
        vm_release(vm);
        vm_native_stop(vm);
        pthread_join(n->reader, NULL);
        goto fail;
    }
    if (is_root == 1) {
        uk_a_inc_i32(&vm->refs);
        error = pthread_create(&n->spawner, NULL, spawner_loop, vm);
        if (error) {
            vm_release(vm);
            vm_native_stop(vm);
            pthread_join(n->launcher, NULL);
            pthread_join(n->reader, NULL);
            goto fail;
        }
        n->has_spawner = 1;
    }
    struct uk_boot_info *boot = (void *)(uintptr_t)vm->vcpus[0].ctx.boot_info_va;
    boot->flags |= UK_BOOT_FLAG_NATIVE;
    return 0;
fail:
    vm_native_free(vm);
    vm->native = NULL;
    return -error;
}

int vm_native_mount(uk_vm_t *vm)
{
    if (!(vm->image_flags & UK_IMG_FLAG_NATIVE))
        return -EOPNOTSUPP;
    return open_session(vm);
}

UK_API int uk_add_native_lib(uk_vm_t *vm, const char *host_dir, const char *target)
{
    if (!vm || !host_dir || (*host_dir && *host_dir != '/') || !target || *target != '/' ||
        strpbrk(target, ":;$") || (target[1] ? target[strlen(target) - 1] == '/' : *host_dir != 0))
        return -EINVAL;
    struct uk_native *n = vm->native;
    if (!n || (vm->cfg_flags & UK_CFG_FLAG_NATIVE_ONLY) ||
        !(vm->image_flags & UK_IMG_FLAG_NATIVE_LIB))
        return -EOPNOTSUPP;
    if (vm->vcpus[0].ctx.started || vm->state != UK_STATE_IDLE)
        return -EBUSY;
    if (!*host_dir) {
        struct ukn_native_lib exclusion = { .dir_fd = -1, .target = (uintptr_t)target };
        return ioctl(n->fd, UKN_ADD_NATIVE_LIB, &exclusion) < 0 ? -errno : 0;
    }
    char *path = NULL;
    if (asprintf(&path, "%s%s%s", n->library_path ? n->library_path : "",
                 n->library_path ? ":" : "", target) < 0)
        return -ENOMEM;
    int fd = open(host_dir, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    int rc = -errno;
    if (fd >= 0) {
        struct ukn_native_lib lib = { .dir_fd = fd, .target = (uintptr_t)target };
        rc = ioctl(n->fd, UKN_ADD_NATIVE_LIB, &lib) < 0 ? -errno : 0;
        close(fd);
    }
    if (rc) {
        free(path);
        return rc;
    }
    free(n->library_path);
    n->library_path = path;
    return 0;
}

int vm_native_set_rootfs(uk_vm_t *vm, uint64_t export_id, int read_only)
{
    struct uk_native *n = vm->native;
    if (!n)
        return -ENODEV;
    int fd = vm_native_export_dir_fd(vm, export_id);
    if (fd < 0)
        return fd;
    struct ukn_rootfs r = {
        .dir_fd = fd,
        .flags = read_only ? UKN_ROOTFS_F_RDONLY : 0U,
    };
    int rc;
    do {
        rc = ioctl(n->fd, UKN_SET_ROOTFS, &r);
    } while (rc < 0 && errno == EINTR);
    int err = rc < 0 ? -errno : 0;
    close(fd);
    return err;
}
