/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "internal.h"
#include "uk_native.h"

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
UK_STATIC_ASSERT(sizeof(struct ukn_exec) == 64, "native exec ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_exec_input) == 40, "native exec input ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_stage_exec) == 48, "native staged image ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_provide_exec) == 32, "native provide exec ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_exchange) == 144, "native exchange ABI");
UK_STATIC_ASSERT(sizeof(struct ukn_signal) == 16, "native signal ABI");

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
    char *args[]; /* empty for UKN_EXEC_REPLACE */
};

/* A leader can exit long before its thread group becomes waitable. */
struct child {
    struct child *next;
    pid_t pid;
    uint32_t generation;
};

struct launch_record {
    struct child *child;
    struct launch_job *job;
};

struct uk_native {
    int fd;
    pthread_t reader, launcher;
    pthread_mutex_t lock;
    pthread_cond_t work;
    struct ukn_config config;
    struct launch_record *records;
    unsigned records_cap;
    struct launch_job *first, *last;
    struct child *exited;
    struct ukn_request *queue;
    unsigned reader_limit, capacity, max_capacity;
    unsigned head, count;
    struct prefetch_buf *prefetch;
    struct ukn_ring_ctrl *ring_ctrl;
    int error;
    uk_atomic_i32_t stopping;
};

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

static int reap_child(struct child *child, int options)
{
    pid_t rc;
    do {
        rc = waitpid(child->pid, NULL, options);
    } while (rc < 0 && errno == EINTR);
    if (!rc)
        return 0;
    free(child);
    return 1;
}

static void sweep_exited_locked(struct uk_native *n)
{
    struct child *list = n->exited;
    if (!list)
        return;
    n->exited = NULL;
    pthread_mutex_unlock(&n->lock);
    struct child *still = NULL;
    while (list) {
        struct child *next = list->next;
        if (!reap_child(list, WNOHANG)) {
            list->next = still;
            still = list;
        }
        list = next;
    }
    pthread_mutex_lock(&n->lock);
    while (still) {
        struct child *next = still->next;
        still->next = n->exited;
        n->exited = still;
        still = next;
    }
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

/* Shared enqueue + empty-to-nonempty IRQ transition for launcher notifications. */
static int enqueue_and_notify(uk_vm_t *vm, const struct ukn_request *events, size_t n_events,
                              int handle_exit)
{
    struct uk_native *n = vm->native;
    int notify = !n->count;
    (void)handle_exit;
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

        struct child *reap_now = NULL;
        pthread_mutex_lock(&n->lock);
        if (ex.req.slot >= n->config.task_limit ||
            (ex.req.type != UKN_DROP_MAP && !ex.req.generation)) {
            n->error = -EPROTO;
            pthread_mutex_unlock(&n->lock);
            uk_raise_irq_mask(vm, 1U << UKN_IRQ);
            break;
        }
        if (ex.req.type == UKN_EXIT && ex.req.slot < n->records_cap) {
            struct launch_record *record = &n->records[ex.req.slot];
            struct child *child = record->child;
            if (child && ex.req.generation == child->generation) {
                record->child = NULL;
                reap_now = child;
            }
        }
        int notify = !n->count;
        enqueue_locked(n, &ex.req);
        int err = n->error;
        pthread_mutex_unlock(&n->lock);

        if (reap_now && !reap_child(reap_now, WNOHANG)) {
            pthread_mutex_lock(&n->lock);
            reap_now->next = n->exited;
            n->exited = reap_now;
            pthread_cond_broadcast(&n->work);
            pthread_mutex_unlock(&n->lock);
        }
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

/* A runtime may itself have missing standard streams. Reserve 0..2 for
 * the launcher's placeholders even when the kernel reuses those numbers. */
static int above_stdio(int fd)
{
    if (fd < 0 || fd > STDERR_FILENO)
        return fd;
    int moved = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    int error = errno;
    close(fd);
    errno = error;
    return moved;
}

/* Leave 0..2 empty for Guest streams. Keep only CLOEXEC descriptors. */
static int close_inherited(int session, int report, int exe)
{
    unsigned keep[] = { session, report, exe };
    unsigned start = 0;
    for (unsigned i = 0; i < 3; i++) {
        for (unsigned j = i + 1; j < 3; j++) {
            if (keep[j] < keep[i]) {
                unsigned tmp = keep[i];
                keep[i] = keep[j];
                keep[j] = tmp;
            }
        }
        if (start < keep[i] && syscall(SYS_close_range, start, keep[i] - 1, 0))
            return -1;
        start = keep[i] + 1;
    }
    return syscall(SYS_close_range, start, UINT_MAX, 0);
}

/* Use raw per-thread credential changes after fork. A privileged VM
 * launcher must not grant its credentials to a writable export. */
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

/* exec preserves ignored dispositions and the caller's signal mask.
 * Replace the VM launcher's state, including signals reserved by libc.
 * Both supported Linux ABIs use this layout for rt_sigaction. */
static int inherit_signals(const struct ukn_exec *exec)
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
        action.handler = exec->launch.ignored & (UINT64_C(1) << (sig - 1)) ? SIG_IGN : SIG_DFL;
        if (syscall(SYS_rt_sigaction, sig, &action, NULL, sizeof(action.mask)))
            return -1;
    }
    return syscall(SYS_rt_sigprocmask, SIG_SETMASK, &exec->launch.blocked, NULL,
                   sizeof(exec->launch.blocked));
}

static void launch(struct uk_native *n, int report, int exe, struct launch_job *job)
{
    int session = n->fd;
    struct ukn_bind bind = {
        .slot = job->exec.slot,
        .generation = job->exec.generation,
        .streams = job->exec.launch.streams,
        .image_fd = exe,
    };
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
    struct sock_fprog prog = { .len = sizeof(filter) / sizeof(filter[0]), .filter = filter };
    /* Give each mounted launch tree its own job-control session. A
     * child can create process groups without joining the runtime's. */
    if (setsid() < 0 || close_inherited(session, report, exe) ||
        inherit_signals(&job->exec) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        drop_privileges() ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) ||
        ioctl(session, UKN_BIND_SLOT, &bind) || close(session) ||
        syscall(SYS_execveat, exe, "", job->args,
                job->args + job->exec.argc + 1, AT_EMPTY_PATH)) {
        int error = errno;
        while (write(report, &error, sizeof(error)) < 0 && errno == EINTR) {}
    }
    _exit(127);
}

static int start_child(struct uk_native *n, int exe, struct launch_job *job)
{
    unsigned slot = job->exec.slot;
    int p[2];
    if (pipe2(p, O_CLOEXEC))
        return -errno;
    p[1] = above_stdio(p[1]);
    if (p[1] < 0) {
        int error = errno;
        close(p[0]);
        return -error;
    }
    /* Serialize publication with an immediate exit in the reader. */
    pthread_mutex_lock(&n->lock);
    if (ensure_records_locked(n, slot) ||
        n->records[slot].child || uk_a_load_i32(&n->stopping)) {
        pthread_mutex_unlock(&n->lock);
        close(p[1]);
        close(p[0]);
        return -EBUSY;
    }
    struct child *child = malloc(sizeof(*child));
    if (!child) {
        pthread_mutex_unlock(&n->lock);
        close(p[1]);
        close(p[0]);
        return -ENOMEM;
    }
    pid_t pid = fork();
    if (!pid)
        launch(n, p[1], exe, job);
    int error = errno;
    if (pid > 0) {
        child->pid = pid;
        child->generation = job->exec.generation;
        n->records[slot].child = child;
    }
    pthread_mutex_unlock(&n->lock);
    close(p[1]);
    if (pid < 0) {
        free(child);
        close(p[0]);
        return -error;
    }
    ssize_t got;
    do {
        got = read(p[0], &error, sizeof(error));
    } while (got < 0 && errno == EINTR);
    close(p[0]);
    /* CLOEXEC precedes sched_process_exec. EOF can also mean death
     * before activation, without an EXEC or EXIT notification. */
    if (got != sizeof(error))
        error = EIO;
    unsigned zero_retries = 0;
    while (!got) {
        unsigned state = slot;
        pthread_mutex_lock(&n->lock);
        struct child *cur = slot < n->records_cap ? n->records[slot].child : NULL;
        int exited = !cur || cur->pid != pid;
        int rc = ioctl(n->fd, UKN_SLOT_STATE, &state);
        pthread_mutex_unlock(&n->lock);
        if (exited || (!rc && state == 2))
            return 0;
        if (rc && errno == EINTR)
            continue;
        if (rc || uk_a_load_i32(&n->stopping))
            break;
        if (!state && ++zero_retries > 20)
            break;
        usleep(100);
    }
    pthread_mutex_lock(&n->lock);
    child = slot < n->records_cap ? n->records[slot].child : NULL;
    if (child && child->pid == pid)
        n->records[slot].child = NULL;
    else
        child = NULL;
    pthread_mutex_unlock(&n->lock);
    if (child)
        reap_child(child, 0);
    return -error;
}

/* The existing Host task will execute the new file itself. Keep the
 * token lookup and file checks off the vCPU, just as for a new launcher.
 * The ioctl takes references before this worker releases its snapshot. */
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

static void *launch_jobs(void *arg)
{
    uk_vm_t *vm = arg;
    struct uk_native *n = vm->native;
    pthread_mutex_lock(&n->lock);
    while (!uk_a_load_i32(&n->stopping)) {
        if (n->exited)
            sweep_exited_locked(n);
        if (!n->first) {
            if (n->exited) {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_nsec += 20000000L;
                if (ts.tv_nsec >= 1000000000L) {
                    ts.tv_sec += 1;
                    ts.tv_nsec -= 1000000000L;
                }
                pthread_cond_timedwait(&n->work, &n->lock, &ts);
            } else {
                pthread_cond_wait(&n->work, &n->lock);
            }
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
            int fd = job->exec.token ? vm_native_exec_fd(vm, job->exec.token)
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
        int fd = vm_native_exec_fd(vm, job->exec.token);
        int rc = fd;
        if (fd >= 0) {
            rc = replacing ? stage_exec(n, job, fd) : start_child(n, fd, job);
            close(fd);
        }
        free(job);
        if (rc || replacing) {
            if (!replacing)
                event.type = UKN_LAUNCH_FAILED;
            event.result = rc;
            pthread_mutex_lock(&n->lock);
            enqueue_and_notify(vm, &event, 1, 0);
        }
        pthread_mutex_lock(&n->lock);
    }
    pthread_mutex_unlock(&n->lock);
    vm_release(vm);
    return NULL;
}

/* Snapshot all Guest memory before returning control to the vCPU. */
static int submit_exec(struct uk_native *n, uk_arena_t *arena, uint64_t gpa, uint64_t size)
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
        if (!e.generation || e.slot >= n->config.task_limit ||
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
    } else if (!e.token || (e.launch.streams & ~UKN_STREAMS_MASK) || e.launch.reserved) {
        return -EINVAL;
    }
    uint64_t count = (uint64_t)e.argc + e.envc;
    if (!e.generation || e.slot >= n->config.task_limit || !e.argc ||
        count > e.bytes || e.bytes > UKN_ARG_MAX || count > UKN_ARG_MAX / sizeof(char *))
        return -EINVAL;
    if (!validate_rw_range(arena, e.strings_gpa, e.bytes))
        return -EFAULT;
    size_t ptr_bytes = replacing ? 0 : (size_t)(count + 2) * sizeof(char *);
    struct launch_job *job = calloc(1, sizeof(*job) + ptr_bytes + e.bytes);
    if (!job)
        return -ENOMEM;
    job->exec = e;
    job->strings = (char *)job->args + ptr_bytes;
    memcpy(job->strings, arena->base + e.strings_gpa, e.bytes);
    if (!replacing) {
        char *ptr = job->strings;
        char *end = ptr + e.bytes;
        for (unsigned i = 0; i < count; i++) {
            job->args[i + (i >= e.argc)] = ptr;
            ptr = memchr(ptr, 0, end - ptr);
            if (!ptr) {
                free(job);
                return -EINVAL;
            }
            ptr++;
        }
        if (ptr != end) {
            free(job);
            return -EINVAL;
        }
    }
    pthread_mutex_lock(&n->lock);
    int rerr = ensure_records_locked(n, e.slot);
    if (rerr) {
        pthread_mutex_unlock(&n->lock);
        free(job);
        return rerr;
    }
    struct launch_record *record = &n->records[e.slot];
    if (record->job || (!replacing && record->child) || uk_a_load_i32(&n->stopping)) {
        pthread_mutex_unlock(&n->lock);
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
    if (req->kind == UK_YIELD_NATIVE_TRANSFER) {
        /* This runs inline on the yielding vCPU. Never wait for the
         * reader, launcher, another vCPU or an application thread. */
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
        if (!gpa || req->basic.a1 > 64 || (req->basic.a2 & ~UKN_SIGNAL_FORCE))
            return -EINVAL;
        struct ukn_signal signal = {
            .task = gpa, .sig = req->basic.a1, .flags = req->basic.a2,
        };
        return ioctl(n->fd, UKN_SIGNAL, &signal) ? -errno : 0;
    }
    if (req->kind == UK_YIELD_NATIVE_EXEC) {
        if (req->basic.a2)
            return -EINVAL;
        return submit_exec(n, arena, gpa, req->basic.a1);
    }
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
        /* Direct non-blocking reply on the vCPU: avoids a 4th OS thread wakeup
         * on the critical path while transport stays parked in RECV|PULL_INLINE. */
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
        if (pthread_equal(n->launcher, pthread_self()))
            pthread_detach(n->launcher);
        else
            pthread_join(n->launcher, NULL);
        if (pthread_equal(n->reader, pthread_self()))
            pthread_detach(n->reader); /* destroy from notify */
        else
            pthread_join(n->reader, NULL);
    }
}

/* Only after the launcher, reader and every vCPU have dropped their references. */
void vm_native_free(uk_vm_t *vm)
{
    struct uk_native *n = vm->native;
    if (!n)
        return;
    for (unsigned i = 0; n->records && i < n->records_cap; i++) {
        if (n->records[i].child)
            reap_child(n->records[i].child, 0);
        free(n->records[i].job);
    }
    while (n->exited) {
        struct child *child = n->exited;
        n->exited = child->next;
        reap_child(child, 0);
    }
    pthread_cond_destroy(&n->work);
    close(n->fd);
    pthread_mutex_destroy(&n->lock);
    free(n->prefetch);
    free(n->records);
    free(n->queue);
    free(n);
}

/* Sample the limits once per VM, before allocating the session. */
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
    struct uk_native *n = calloc(1, sizeof(*n));
    if (!n) {
        close(fd);
        return -ENOMEM;
    }
    n->fd = fd;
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
    /* A launch, request, cancellation and exit can coexist per binding.
     * Start small and grow records/queue dynamically on demand up to task_limit. */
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
