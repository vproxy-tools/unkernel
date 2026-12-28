/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include "../native.h"
#ifdef __linux__
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <signal.h>
#endif

/* A queue joins the pool on first use and keeps one context reference
 * through the last native completion and cleanup. Pool links and tickets
 * belong to pool.lock. A worker drops that lock before taking q->lock. */
enum { FILE_TEST_THREADS = 2, FILE_TEST_SLOTS = 8 };
static struct {
    host_mutex_t lock;
    host_cond_t ready;
    struct file_queue *head, *tail;
    struct host_context *retiring;
    unsigned users, threads, busy, pending;
} pool = {
    .lock = HOST_MUTEX_INIT,
#ifdef _WIN32
    .ready = CONDITION_VARIABLE_INIT
#else
    .ready = PTHREAD_COND_INITIALIZER
#endif
};

static int spawn(void);

static void signal_pool(void)
{
#ifdef _WIN32
    WakeConditionVariable(&pool.ready);
#else
    pthread_cond_signal(&pool.ready);
#endif
}

static int join_pool(struct file_queue *q)
{
    if (q->joined)
        return 0;
    if (q->fail_start)
        return q->fail_start;
    host_lock(&pool.lock);
    if (!pool.threads) {
        int rc = spawn();
        if (rc) {
            host_unlock(&pool.lock);
            return rc;
        }
        ++pool.threads;
    }
    ++pool.users;
    host_unlock(&pool.lock);
    host_retain(q->ctx);
    q->joined = true;
    return 0;
}

static void leave_pool(struct file_queue *q)
{
    host_lock(&pool.lock);
    struct host_context *release = q->ctx;
    if (!--pool.users) {
        /* Keep the library visibly in use until idle threads have
         * left the pool. A new user can take over during teardown. */
        pool.retiring = release;
        release = NULL;
#ifdef _WIN32
        WakeAllConditionVariable(&pool.ready);
#else
        pthread_cond_broadcast(&pool.ready);
#endif
    }
    host_unlock(&pool.lock);
    if (release)
        host_put(release);
}

static void append_ready(struct file_queue *q)
{
    if (pool.tail)
        pool.tail->ready_next = q;
    else
        pool.head = q;
    pool.tail = q;
    q->ready_next = NULL;
}

/* A guest limit check and the subsequent change must see the same size.
 * Unlimited writers can run together, but never pass a queued limited
 * writer. Reads and other unrelated operations remain eligible. */
static bool eligible(struct file_job *job, unsigned *active, bool *blocked)
{
    if (!file_changes_size(job))
        return true;
    if (*blocked)
        return false;
    if (job->flags & UK_FILE_LIMIT) {
        *blocked = true;
        if (*active)
            return false;
    }
    ++*active;
    return true;
}

/* Dispatch one turn per queue in round-robin order. Tickets do not
 * reference jobs, so cancellation can immediately recycle a slot. */
static void schedule(struct file_queue *q)
{
    unsigned wanted = q->service, active = q->size_active;
    bool blocked = q->size_exclusive;
    for (struct file_job *job = q->queued.head; job; job = job->next)
        wanted += eligible(job, &active, &blocked);
    if (!q->joined || q->assigned >= wanted ||
        (q->pressure && q->assigned + q->workers >= FILE_TEST_THREADS))
        return;
    ++q->assigned;
    host_lock(&pool.lock);
    if (!q->tickets++)
        append_ready(q);
    ++pool.pending;
    if (pool.threads < FILE_TOTAL_WORKERS && pool.pending + pool.busy > pool.threads &&
        !spawn())
        ++pool.threads;
    signal_pool();
    host_unlock(&pool.lock);
}

static struct file_queue *next_queue(bool returning)
{
    host_lock(&pool.lock);
    if (returning)
        --pool.busy;
    while (!pool.head && pool.users) {
#ifdef _WIN32
        SleepConditionVariableSRW(&pool.ready, &pool.lock, INFINITE, 0);
#else
        pthread_cond_wait(&pool.ready, &pool.lock);
#endif
    }
    struct file_queue *q = pool.head;
    if (q) {
        pool.head = q->ready_next;
        if (!pool.head)
            pool.tail = NULL;
        if (--q->tickets)
            append_ready(q);
        --pool.pending;
        ++pool.busy;
    } else {
        --pool.threads;
    }
    struct host_context *release = NULL;
    if (q || !pool.threads) {
        release = pool.retiring;
        pool.retiring = NULL;
    }
    host_unlock(&pool.lock);
    if (release)
        host_put(release);
    return q;
}

static void wake(struct file_queue *q)
{
#ifdef _WIN32
    WakeAllConditionVariable(&q->changed);
#else
    pthread_cond_broadcast(&q->changed);
#endif
}

static void wait_change(struct file_queue *q)
{
#ifdef _WIN32
    SleepConditionVariableSRW(&q->changed, &q->lock, INFINITE, 0);
#else
    pthread_cond_wait(&q->changed, &q->lock);
#endif
}

static void release_exports(struct file_queue *q)
{
    for (uint32_t i = 0; i < q->export_count; ++i) {
        file_close(q->exports[i].fd);
#ifndef _WIN32
        if (q->exports[i].cred_lock_init) {
            for (unsigned b = 0; b < ROOTLESS_CRED_BUCKETS; ++b) {
                struct rootless_cred_entry *e = q->exports[i].cred_buckets[b];
                while (e) {
                    struct rootless_cred_entry *next = e->next;
                    free(e);
                    e = next;
                }
            }
            host_mutex_destroy(&q->exports[i].cred_lock);
        }
#endif
    }
    if (q->export_count)
        host_release(q->ctx, q->export_count);
    free(q->exports);
}

int host_file_attach(struct host_context *ctx)
{
    struct file_queue *q = calloc(1, sizeof(*q));
    if (!q)
        return -12;
    const uk_syscall_env_t *env = &ctx->env;
    int rc = -22;
    if (!env->export_count || !env->exports)
        goto fail;
    q->ctx = ctx;
    q->exports = calloc(env->export_count, sizeof(*q->exports));
    if (!q->exports) {
        rc = -12;
        goto fail;
    }
    for (uint32_t i = 0; i < env->export_count; ++i) {
        const uk_file_export_t *item = &env->exports[i];
        rc = -22;
        if (!item->id || !item->host_path || !*item->host_path ||
            (item->read_only & ~UK_FILE_EXPORT_MASK))
            goto fail;
        for (uint32_t j = 0; j < i; ++j)
            if (q->exports[j].id == item->id)
                goto fail;
        struct file_export *root = &q->exports[i];
        root->read_only = (item->read_only & UK_FILE_EXPORT_READ_ONLY) != 0;
        root->native_exec = (item->read_only & UK_FILE_EXPORT_NATIVE_EXEC) != 0;
        root->rootless_map = (item->read_only & UK_FILE_EXPORT_ROOTLESS_MAP) != 0;
#ifndef __linux__
        if (root->native_exec) {
            rc = -95;
            goto fail;
        }
#endif
#ifndef _WIN32
        if (root->rootless_map) {
            if (host_mutex_init(&root->cred_lock)) {
                rc = -12;
                goto fail;
            }
            root->cred_lock_init = true;
        }
#endif
        uint64_t generation;
        rc = host_reserve(ctx, 1, &generation);
        if (rc) {
#ifndef _WIN32
            if (root->cred_lock_init) {
                host_mutex_destroy(&root->cred_lock);
                root->cred_lock_init = false;
            }
#endif
            goto fail;
        }
        rc = file_open_root(item->host_path, &root->fd);
        if (rc) {
            host_release(ctx, 1);
#ifndef _WIN32
            if (root->cred_lock_init) {
                host_mutex_destroy(&root->cred_lock);
                root->cred_lock_init = false;
            }
#endif
            goto fail;
        }
        root->id = item->id;
        ++q->export_count;
    }
    rc = -12;
    if (host_mutex_init(&q->lock))
        goto fail;
#ifdef _WIN32
    InitializeConditionVariable(&q->changed);
#else
    if (pthread_cond_init(&q->changed, NULL)) {
        host_mutex_destroy(&q->lock);
        goto fail;
    }
#endif
    ctx->env.exports = NULL;
    ctx->files = q;
    return 0;
fail:
    release_exports(q);
    free(q);
    return rc;
}

/* Serialized by q->lock. Release the retained view at the end of native I/O,
 * even if the ring is full or the VM has stopped. */
static void release_io(struct file_job *job)
{
    if (job->buffer.release) {
        job->buffer.release(job->buffer.handle);
        job->buffer = (struct uk_file_buffer){0};
        job->data = NULL;
    }
}

void host_file_destroy(struct host_context *ctx)
{
    struct file_queue *q = ctx->files;
    if (!q)
        return;
    for (unsigned c = 0; c < q->chunk_count; ++c) {
        for (unsigned i = 0; i < FILE_CHUNK_SLOTS; ++i) {
            free(q->buffer_chunks[c][i]);
            if (q->slot_chunks[c][i].op == UK_HOST_FILE_OP_RENAME ||
                q->slot_chunks[c][i].op == UK_HOST_FILE_OP_SYMLINK ||
                q->slot_chunks[c][i].op == UK_HOST_FILE_OP_LINK)
                free(q->slot_chunks[c][i].data);
        }
        free(q->buffer_chunks[c]);
        free(q->slot_chunks[c]);
    }
#ifndef _WIN32
    pthread_cond_destroy(&q->changed);
#endif
#ifdef __linux__
    file_ipc_destroy(q);
#endif
    release_exports(q);
    host_mutex_destroy(&q->lock);
    free(q->requests.buckets);
    free(q->objects.buckets);
    free(q);
}

/* Use the same notification guard for workers, socket events and IOCP.
 * RING or CANCEL can free capacity inside a nested callback which
 * detaches this VM. Retain the queue through the last callback return. */
static void notify_and_unlock(struct file_queue *q)
{
    if (!q->pending || q->stopping || q->gate == UK_FILE_HOLD_IRQ) {
        host_unlock(&q->lock);
        return;
    }
    q->pending = false;
    host_retain(q->ctx);
    host_unlock(&q->lock);
    socket_notify_with(q->ctx, true);
    host_put(q->ctx);
}

void host_file_stop(struct host_context *ctx)
{
    struct file_queue *q = ctx->files;
    if (!q)
        return;
    host_lock(&q->lock);
    if (q->stopping) {
        host_unlock(&q->lock);
        return;
    }
    q->stopping = true;
#ifdef __linux__
    file_ipc_stop(q);
#endif
    q->ring = NULL;
    q->discarded += (int32_t)(q->queued.count + q->deferred);
    for (struct file_job *j = q->queued.head; j; j = j->next) {
        j->queued = false;
        release_io(j);
    }
    q->queued = q->done = (struct file_list){0};
    q->deferred = 0;
    q->service = true;
    schedule(q);
    host_unlock(&q->lock);
}

static struct file_job *take(struct file_list *list, struct file_job *job)
{
    if (job->prev)
        job->prev->next = job->next;
    else
        list->head = job->next;
    if (job->next)
        job->next->prev = job->prev;
    else
        list->tail = job->prev;
    job->next = job->prev = NULL;
    job->queued = false;
    --list->count;
    return job;
}

static struct file_job *take_ready(struct file_queue *q)
{
    struct file_job *job = q->queued.head;

    unsigned active = q->size_active;
    bool blocked = q->size_exclusive;
    while (job && !eligible(job, &active, &blocked))
        job = job->next;
    if (job && file_changes_size(job)) {
        q->size_active = active;
        q->size_exclusive = blocked;
        job->size_active = true;
    }
    return job ? take(&q->queued, job) : NULL;
}

static void release_size(struct file_queue *q, struct file_job *job)
{
    if (job->size_active) {
        job->size_active = false;
        --q->size_active;
        q->size_exclusive = false;
        schedule(q);
    }
}

static void push(struct file_list *list, struct file_job *job)
{
    job->prev = list->tail;
    if (list->tail)
        list->tail->next = job;
    else
        list->head = job;
    list->tail = job;
    ++list->count;
}

static void enqueue(struct file_queue *q, struct file_job *job)
{
    job->queued = true;
    push(&q->queued, job);
    schedule(q);
}

/* A close waiting on operations must not occupy a worker. The last
 * operation to finish or be cancelled queues it exactly once. */
static void drop_reference(struct file_queue *q, struct file_object *o)
{
    if (o && !--o->refs && o->closing) {
        --q->deferred;
        enqueue(q, &o->close);
    }
}

static void drop_references(struct file_queue *q, struct file_job *job)
{
    if (job->op == UK_HOST_FILE_OP_CLOSE)
        return;
    drop_reference(q, job->ref);
    drop_reference(q, job->ref2);
    job->ref = job->ref2 = NULL;
}

static void barrier(struct file_queue *q, uint32_t stage)
{
    if (q->gate != stage)
        return;
    ++q->gated;
    while (q->gate == stage)
        wait_change(q);
    --q->gated;
}

/* Delay only one writer between append and position query. Another
 * independent open can still advance EOF while this writer waits. */
void file_append_gate(struct file_queue *q, struct file_job *job)
{
    host_lock(&q->lock);
    release_size(q, job);
    if (!q->gated)
        barrier(q, UK_FILE_AFTER_APPEND);
    host_unlock(&q->lock);
}

/* Recycle a canceled or published job. A freed request slot can wake
 * submitters even when no new completion interrupt is needed. */
static bool release_slot(struct file_queue *q, struct file_job *job)
{
    host_remove(&q->requests, &job->node);
    if (job->op == UK_HOST_FILE_OP_CLOSE) {
        --q->closing;
        host_remove(&q->objects, &job->ref->node);
        free(job->ref);
        return false;
    }
    if (job->result.token) {
        struct file_object *o = host_find(&q->objects, job->result.token);
        o->published = true;
    }
    if (job->op == UK_HOST_FILE_OP_RENAME || job->op == UK_HOST_FILE_OP_SYMLINK ||
        job->op == UK_HOST_FILE_OP_LINK) {
        free(job->data);
        job->data = NULL;
    }
    job->result.request_id = 0;
    bool wake_submitters = q->need_space;
    q->need_space = false;
    return wake_submitters;
}

/* q->lock serializes producers with registration and stop. Only a full
 * ring queues completions. Older queued records precede the new one. */
static void fill_ring(struct file_queue *q, struct file_job *job, bool batch)
{
    struct uk_file_ring *ring = q->ring;
    while (q->done.head || job) {
        uint32_t tail;
        if (!host_ring_space(&ring->state, &tail)) {
            if (job)
                push(&q->done, job);
            break;
        }
        struct file_job *ready = q->done.head;
        if (ready) {
            take(&q->done, ready);
        } else {
            ready = job;
            job = NULL;
        }
        struct uk_file_record *record = &ring->entries[tail % UK_RING_CAPACITY];
        record->reply = ready->result;
        if (ready->result.data_len)
            memcpy(record->data, ready->data, ready->result.data_len);
        bool space = release_slot(q, ready);
        if (host_ring_publish(&ring->state, tail) || space) {
            if (batch)
                q->batch_pending = true;
            else
                q->pending = true;
        }
    }
}

/* Called with lock held after the last native user has returned. The
 * ring can immediately retire the slot or free a close job's object. */
static void publish(struct file_queue *q, struct file_job *job, int rc, bool batch)
{
    --q->running;
    if (job->buffer.release && rc > (int)job->capacity)
        rc = -5;
    release_io(job);
    if (q->stopping)
        return;
    job->result.result = rc;
    drop_references(q, job);
    fill_ring(q, job, batch);
}

#ifdef _WIN32
void file_submission_gate(struct file_queue *q)
{
    host_lock(&q->lock);
    barrier(q, UK_FILE_AFTER_SUBMISSION);
    host_unlock(&q->lock);
}

/* The last of the submitter, packet and optional CancelIoEx caller owns
 * publication. A test delivery barrier parks the result, never IOCP. */
static void finish_io(struct file_queue *q, struct file_job *job, bool batch)
{
    if (job->submitting || job->canceling || !job->arrived)
        return;
    if (q->gate == UK_FILE_BEFORE_DELIVERY) {
        job->held = true;
        ++q->gated;
        return;
    }
    job->outstanding = false;
    --q->inflight;
    release_size(q, job);
    publish(q, job, job->io_result, batch);
    if (q->stopping && !q->inflight && !q->workers) {
        q->service = true;
        schedule(q);
    }
}

void file_complete(struct file_queue *q, struct file_job *job, int rc)
{
    host_lock(&q->lock);
    if (job->outstanding && !job->arrived) {
        if (job->submitting && q->early < INT32_MAX)
            ++q->early;
        if (q->packets < INT32_MAX)
            ++q->packets;
        job->arrived = true;
        job->io_result = rc;
        finish_io(q, job, true);
    }
    host_unlock(&q->lock);
}

/* IOCP merges any newly published file completions with the socket
 * events from the same packet batch. */
bool file_take_irq(struct host_context *ctx)
{
    struct file_queue *q = ctx->files;
    if (!q)
        return false;
    host_lock(&q->lock);
    bool pending = q->batch_pending && !q->stopping;
    q->batch_pending = false;
    host_unlock(&q->lock);
    return pending;
}

/* Only workers perform cancellation. Never reuse the OVERLAPPED on
 * success or ERROR_NOT_FOUND until the original packet has arrived. */
static bool service_io(struct file_queue *q)
{
    for (unsigned c = 0; c < q->chunk_count; ++c) {
        for (unsigned i = 0; i < FILE_CHUNK_SLOTS; ++i) {
            struct file_job *job = &q->slot_chunks[c][i];
            if (!job->outstanding || job->submitting || job->canceling)
                continue;
            if (job->held && q->gate != UK_FILE_BEFORE_DELIVERY) {
                job->held = false;
                --q->gated;
            } else if (!job->arrived && !job->canceled && (job->cancel_requested || q->stopping)) {
                job->canceling = job->canceled = true;
                if (q->cancellations < INT32_MAX)
                    ++q->cancellations;
                host_unlock(&q->lock);
                file_cancel_io(q, job);
                host_lock(&q->lock);
                job->canceling = false;
            } else {
                continue;
            }
            finish_io(q, job, false);
            notify_and_unlock(q);
            host_lock(&q->lock);
            return true;
        }
    }
    return false;
}
#endif

/* Called by the last worker, including when no completions were consumed.
 * An already completed close left an invalid fd in its reserved slot. */
static void cleanup_files(struct file_queue *q)
{
    while (q->objects.first) {
        struct file_object *o = (struct file_object *)q->objects.first;
        host_remove(&q->objects, &o->node);
        if (o->fd != HOST_FILE_INVALID)
            file_close_object(q, o);
        free(o);
    }
    host_lock(&q->lock);
    q->live = q->closing = 0;
    host_unlock(&q->lock);
}

#ifdef _WIN32
static DWORD WINAPI worker(void *opaque)
#else
static void *worker(void *opaque)
#endif
{
    (void)opaque;
#ifndef _WIN32
    /* A guest write or truncate can hit the host RLIMIT_FSIZE. Keep
     * SIGXFSZ blocked on these private threads and report EFBIG without
     * changing the embedding process's signal disposition. */
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGXFSZ);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);
#endif
    for (struct file_queue *q = next_queue(false); q; q = next_queue(true)) {
        host_lock(&q->lock);
        --q->assigned;
        ++q->workers;
        if (q->workers > (unsigned)q->starts)
            q->starts = (int32_t)q->workers;
        if (q->service) {
            q->service = false;
#ifdef _WIN32
            while (q->inflight && service_io(q))
                ;
#endif
        }
        struct file_job *job = take_ready(q);
        if (!job)
            goto finished;
        ++q->running;
        barrier(q, UK_FILE_BEFORE_IO);
        if (q->stopping) {
            release_io(job);
            release_size(q, job);
            --q->running;
            goto finished;
        }
        /* At final CLOSE all earlier operations released the object.
         * Hold just this worker with every native handle still live. */
        if (job->op == UK_HOST_FILE_OP_CLOSE && !q->gated)
            barrier(q, UK_FILE_BEFORE_CLOSE);
#ifdef _WIN32
        if (job->op == UK_HOST_FILE_OP_READ ||
            (job->op == UK_HOST_FILE_OP_WRITE && !(job->flags & UK_FILE_UPDATE_POS))) {
            job->submitting = job->outstanding = true;
            ++q->inflight;
        }
#endif
        host_unlock(&q->lock);
        int rc = file_execute(q, job);
        host_lock(&q->lock);
#ifdef _WIN32
        if (!job->outstanding || rc != FILE_DEFERRED)
#endif
            release_size(q, job);
#ifdef _WIN32
        if (job->outstanding) {
            job->submitting = false;
            if (rc != FILE_DEFERRED) {
                /* The OS rejected submission without queuing a packet. */
                job->arrived = true;
                job->io_result = rc;
            }
            finish_io(q, job, false);
            if (job->outstanding && (q->stopping || job->cancel_requested))
                q->service = true;
        } else
#endif
        {
            barrier(q, UK_FILE_BEFORE_DELIVERY);
            publish(q, job, rc, false);
        }
        notify_and_unlock(q);
        host_lock(&q->lock);
finished:
        --q->workers;
        schedule(q);
        bool last = q->stopping && !q->assigned && !q->workers && !q->inflight;
        if (last)
            q->joined = false;
        host_unlock(&q->lock);
        if (last) {
            cleanup_files(q);
            leave_pool(q);
        }
    }
    return 0;
}

static int spawn(void)
{
#ifdef _WIN32
    HANDLE thread = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    if (!thread)
        return -12;
    CloseHandle(thread);
#else
    pthread_t thread;
    if (pthread_create(&thread, NULL, worker, NULL))
        return -12;
    pthread_detach(thread);
#endif
    return 0;
}

static struct file_object *lookup(struct file_queue *q, uint64_t token)
{
    struct file_object *o = host_find(&q->objects, token);
    return o && !o->closing && o->published ? o : NULL;
}

int uk_host_native_exec_fd(const uk_syscall_table_t *table, void *opaque, uint64_t token)
{
#ifdef __linux__
    if (!uk_host_native_provider(table))
        return -EOPNOTSUPP;
    struct host_context *ctx = opaque;
    if (!ctx || !ctx->files)
        return -EBADF;
    struct file_queue *q = ctx->files;
    /* Serialize duplication with CLOSE. The duplicate pins the very same
     * open file even if its name is replaced or the token is retired. */
    host_lock(&q->lock);
    int fd;
    struct file_object *o;
    if (q->stopping || host_stopping(ctx))
        fd = -ESHUTDOWN;
    else if (!(o = lookup(q, token)))
        fd = -EBADF;
    else if (!o->root->native_exec || o->directory)
        fd = -EACCES;
    else if (o->flags & (UK_FILE_WRITE | UK_FILE_RDWR))
        fd = -ETXTBSY;
    else if ((fd = fcntl(o->fd, F_DUPFD_CLOEXEC, 3)) < 0)
        fd = -errno;
    host_unlock(&q->lock);
    if (fd < 0)
        return fd;

    struct stat st;
    if (fstat(fd, &st)) {
        int rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISREG(st.st_mode) || !(st.st_mode & 0111)) {
        close(fd);
        return -EACCES;
    }
    return fd;
#else
    (void)table;
    (void)opaque;
    (void)token;
    return -95;
#endif
}

int uk_host_native_resolve_fd(const uk_syscall_table_t *table, void *opaque, uint64_t token)
{
#ifdef __linux__
    if (!uk_host_native_provider(table))
        return -EOPNOTSUPP;
    struct host_context *ctx = opaque;
    if (!ctx || !ctx->files)
        return -EBADF;
    struct file_queue *q = ctx->files;
    host_lock(&q->lock);
    int fd;
    bool is_dir = false;
    struct file_object *o;
    if (q->stopping || host_stopping(ctx))
        fd = -ESHUTDOWN;
    else if (!(o = lookup(q, token)))
        fd = -EBADF;
    else if (!o->root->native_exec)
        fd = -EACCES;
    else if (!o->directory && (o->flags & (UK_FILE_WRITE | UK_FILE_RDWR)))
        fd = -ETXTBSY;
    else if ((fd = fcntl(o->fd, F_DUPFD_CLOEXEC, 3)) < 0)
        fd = -errno;
    else
        is_dir = o->directory;
    host_unlock(&q->lock);
    if (fd < 0)
        return fd;

    struct stat st;
    if (fstat(fd, &st)) {
        int rc = -errno;
        close(fd);
        return rc;
    }
    if (is_dir) {
        if (!S_ISDIR(st.st_mode)) {
            close(fd);
            return -ENOTDIR;
        }
        return fd;
    }
    if (!S_ISREG(st.st_mode) || !(st.st_mode & 0111)) {
        close(fd);
        return -EACCES;
    }
    return fd;
#else
    (void)table;
    (void)opaque;
    (void)token;
    return -95;
#endif
}

int uk_host_native_mmap_fd(const uk_syscall_table_t *table, void *opaque, uint64_t token,
                           int require_exec, int shared_write)
{
#ifdef __linux__
    if (!uk_host_native_provider(table))
        return -EOPNOTSUPP;
    struct host_context *ctx = opaque;
    if (!ctx || !ctx->files)
        return -EBADF;
    struct file_queue *q = ctx->files;
    host_lock(&q->lock);
    int fd;
    struct file_object *o;
    if (q->stopping || host_stopping(ctx)) {
        fd = -ESHUTDOWN;
    } else if (!(o = lookup(q, token))) {
        fd = -EBADF;
    } else if (o->directory || o->fifo || (require_exec && !o->root->native_exec)) {
        fd = -EACCES;
    } else if (shared_write) {
        /* Do not reopen a path with elevated access. Duplicate the same
         * writable handle granted to the guest at open time. */
        if (require_exec || o->root->read_only || !(o->flags & UK_FILE_RDWR))
            fd = -EACCES;
        else if ((fd = fcntl(o->fd, F_DUPFD_CLOEXEC, 3)) < 0)
            fd = -errno;
    } else if (o->flags & (UK_FILE_WRITE | UK_FILE_RDWR)) {
        char link[64];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", o->fd);
        int ro = open(link, O_RDONLY | O_CLOEXEC);
        if (ro < 0) {
            fd = -errno;
        } else if (ro < 3) {
            fd = fcntl(ro, F_DUPFD_CLOEXEC, 3);
            if (fd < 0)
                fd = -errno;
            close(ro);
        } else {
            fd = ro;
        }
    } else if ((fd = fcntl(o->fd, F_DUPFD_CLOEXEC, 3)) < 0) {
        fd = -errno;
    }
    host_unlock(&q->lock);
    if (fd < 0)
        return fd;

    struct stat st;
    if (fstat(fd, &st)) {
        int rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -ENODEV;
    }
    return fd;
#else
    (void)table;
    (void)opaque;
    (void)token;
    (void)require_exec;
    (void)shared_write;
    return -95;
#endif
}

int uk_host_native_export_dir_fd(const uk_syscall_table_t *table, void *opaque, uint64_t export_id)
{
#ifdef __linux__
    if (!uk_host_native_provider(table))
        return -EOPNOTSUPP;
    struct host_context *ctx = opaque;
    if (!ctx || !ctx->files)
        return -EBADF;
    struct file_queue *q = ctx->files;
    host_lock(&q->lock);
    int fd = -ENOENT;
    if (q->stopping || host_stopping(ctx)) {
        fd = -ESHUTDOWN;
    } else {
        for (uint32_t i = 0; i < q->export_count; ++i) {
            if (q->exports[i].id == export_id) {
                fd = fcntl(q->exports[i].fd, F_DUPFD_CLOEXEC, 3);
                if (fd < 0)
                    fd = -errno;
                break;
            }
        }
    }
    host_unlock(&q->lock);
    return fd;
#else
    (void)table;
    (void)opaque;
    (void)export_id;
    return -95;
#endif
}

static bool mutating(const uk_syscall_req_t *req)
{
    switch (req->op) {
    case UK_HOST_FILE_OP_OPEN:
        return (req->args.file.flags & (UK_FILE_WRITE | UK_FILE_RDWR | UK_FILE_TRUNCATE)) != 0;
    case UK_HOST_FILE_OP_ACCESS:
        return (req->args.file.mode & 2) != 0;
    case UK_HOST_FILE_OP_CREATE: case UK_HOST_FILE_OP_WRITE: case UK_HOST_FILE_OP_TRUNCATE:
    case UK_HOST_FILE_OP_CHMOD: case UK_HOST_FILE_OP_CHOWN: case UK_HOST_FILE_OP_MKDIR:
    case UK_HOST_FILE_OP_UNLINK: case UK_HOST_FILE_OP_RENAME: case UK_HOST_FILE_OP_SYMLINK:
    case UK_HOST_FILE_OP_LINK: case UK_HOST_FILE_OP_UTIMENS: case UK_HOST_FILE_OP_FALLOCATE:
        return true;
    default:
        return false;
    }
}

static int accept_job(struct file_queue *q, const uk_syscall_req_t *req)
{
    if (q->stopping || host_stopping(q->ctx))
        return -108;
    if (!q->ring)
        return -22;
    uint64_t id = req->request_id;
    if (host_find(&q->requests, id))
        return -114;
    const struct uk_file_target *t = &req->args.file.target[0];
    bool by_token = t->target_kind == UK_HOST_FILE_TARGET_TOKEN;
    uint64_t token = by_token ? t->token : t->dir_token;
    struct file_object *o = NULL, *other = NULL;
    struct file_export *root = NULL;
    if (t->target_kind == UK_HOST_FILE_TARGET_EXPORT) {
        for (uint32_t i = 0; i < q->export_count; ++i)
            if (q->exports[i].id == t->token)
                root = &q->exports[i];
        if (!root)
            return -13;
    } else {
        o = lookup(q, token);
        if (!o)
            return -9;
        root = o->root;
        if (root->read_only && mutating(req))
            return -30;
        if ((req->op == UK_HOST_FILE_OP_OPEN || req->op == UK_HOST_FILE_OP_CREATE) &&
            (req->args.file.flags & UK_FILE_TRUNCATE) &&
            !(req->args.file.flags & (UK_FILE_WRITE | UK_FILE_RDWR)))
            return -95;
        if (!o->directory && (!by_token || req->op == UK_HOST_FILE_OP_READDIR ||
                              req->op == UK_HOST_FILE_OP_CHDIR || req->op == UK_HOST_FILE_OP_GETCWD))
            return -20;
        if (by_token && o->directory && (req->op == UK_HOST_FILE_OP_READ ||
            req->op == UK_HOST_FILE_OP_WRITE || req->op == UK_HOST_FILE_OP_TRUNCATE ||
            req->op == UK_HOST_FILE_OP_FALLOCATE))
            return -21;
        if (o->directory && !o->enumerable &&
            (req->op == UK_HOST_FILE_OP_READDIR || req->op == UK_HOST_FILE_OP_FSYNC))
            return -9;
        if (req->op == UK_HOST_FILE_OP_READ && (o->flags & UK_FILE_WRITE))
            return -9;
        if (by_token && !(o->flags & (UK_FILE_WRITE | UK_FILE_RDWR))) {
            if (req->op == UK_HOST_FILE_OP_WRITE || req->op == UK_HOST_FILE_OP_FALLOCATE)
                return -9;
            if (req->op == UK_HOST_FILE_OP_TRUNCATE)
                return -22;
        }
    }
    const struct uk_file_target *dest = &req->args.file.target[1];
    if (dest->dir_token) {
        other = lookup(q, dest->dir_token);
        if (!other)
            return -9;
        if (!other->directory)
            return -20;
        if (other->root != root)
            return -18;
    }
    if (req->op == UK_HOST_FILE_OP_CLOSE) {
        if (!o)
            return -9;
        o->closing = true;
        ++q->closing;
        o->close = (struct file_job){.op = req->op, .ref = o, .result.request_id = id};
        host_insert(&q->requests, &o->close.node, id);
        if (o->refs)
            ++q->deferred;
        else
            enqueue(q, &o->close);
        return 0;
    }
    unsigned capacity = q->pressure ? FILE_TEST_SLOTS : FILE_SLOTS;
    unsigned allocated = q->chunk_count * FILE_CHUNK_SLOTS;
    if (allocated > capacity)
        allocated = capacity;
    unsigned slot = 0;
    while (slot < allocated &&
           q->slot_chunks[slot / FILE_CHUNK_SLOTS][slot % FILE_CHUNK_SLOTS].result.request_id)
        ++slot;
    if (slot == allocated) {
        if (slot >= capacity) {
            q->need_space = true;
            if (q->full < INT32_MAX)
                ++q->full;
            return -11;
        }
        unsigned chunk = q->chunk_count;
        struct file_job *jobs = calloc(FILE_CHUNK_SLOTS, sizeof(*jobs));
        char **bufs = calloc(FILE_CHUNK_SLOTS, sizeof(*bufs));
        if (!jobs || !bufs) {
            free(jobs);
            free(bufs);
            return -12;
        }
        q->buffer_chunks[chunk] = bufs;
        q->slot_chunks[chunk] = jobs;
        q->chunk_count = chunk + 1;
    }
    int rc = join_pool(q);
    if (rc)
        return rc;
    unsigned chunk = slot / FILE_CHUNK_SLOTS;
    unsigned offset = slot % FILE_CHUNK_SLOTS;
    char *data = q->buffer_chunks[chunk][offset];
    if (req->op == UK_HOST_FILE_OP_READ || req->op == UK_HOST_FILE_OP_READDIR) {
        data = req->output;
    } else if (req->op == UK_HOST_FILE_OP_WRITE) {
        data = (char *)req->input; /* Only read by the native write operation. */
    } else if (req->op == UK_HOST_FILE_OP_RENAME || req->op == UK_HOST_FILE_OP_SYMLINK ||
               req->op == UK_HOST_FILE_OP_LINK) {
        data = malloc((size_t)(t->path_len + dest->path_len + 2));
        if (!data)
            return -12;
    } else if (!data) {
        data = q->buffer_chunks[chunk][offset] = malloc(UK_FILE_MAX_INLINE);
        if (!data)
            return -12;
    }
    struct file_job *job = &q->slot_chunks[chunk][offset];
    *job = (struct file_job){
        .op = req->op, .result.request_id = id, .ref = o, .ref2 = other,
        .flags = req->args.file.flags, .mode = req->args.file.mode,
        .uid = req->args.file.uid, .gid = req->args.file.gid,
        .capacity = (uint32_t)req->len, .offset = req->args.file.offset,
        .limit = req->args.file.limit,
        .input_len = req->args.file.input_len ? req->args.file.input_len : req->len,
        .data = data, .buffer = req->file_buffer,
        .root = root
    };
    /* Take both references only after both lookups and the allocation.
     * The same directory may legitimately appear twice. */
    if (o)
        ++o->refs;
    if (other)
        ++other->refs;
    if (t->path_len) {
        memcpy(job->data, t->path, (size_t)t->path_len);
        job->data[t->path_len] = 0;
        job->path = job->data;
    }
    if (dest->path_len) {
        char *path = job->data + t->path_len + 1;
        memcpy(path, dest->path, (size_t)dest->path_len);
        path[dest->path_len] = 0;
        job->path2 = path;
    }
    if (req->op == UK_HOST_FILE_OP_UTIMENS && req->input)
        memcpy(&job->utimens, req->input, sizeof(job->utimens));
    host_insert(&q->requests, &job->node, id);
    enqueue(q, job);
    return 0;
}

int file_submit(struct file_queue *q, const uk_syscall_req_t *req)
{
    host_lock(&q->lock);
    int rc = accept_job(q, req);
    host_unlock(&q->lock);
    return rc;
}

int file_cancel(struct file_queue *q, uint64_t id)
{
    host_lock(&q->lock);
    int rc = -114; /* Never promise cancellation after execution began. */
    if (q->stopping)
        rc = -108;
    else if (!q->ring)
        rc = -22;
    struct file_job *job = q->ring ? host_find(&q->requests, id) : NULL;
    if (job && job->queued && job->op != UK_HOST_FILE_OP_CLOSE) {
        take(&q->queued, job);
        schedule(q);
        release_io(job);
        drop_references(q, job);
        if (release_slot(q, job))
            q->pending = true;
        if (q->canceled < INT32_MAX)
            ++q->canceled;
        rc = 0;
    } else if (job && job->op == UK_HOST_FILE_OP_READDIR && job->buffer.release) {
        /* The worker still owns the buffer. It will publish either the
         * records already copied or the cancellation error. */
        job->cancel_requested = true;
    }
#ifdef _WIN32
    if (rc == -114 && job && job->outstanding && !job->arrived) {
        job->cancel_requested = q->service = true;
        schedule(q);
    }
#endif
    if (rc == -114 && q->late < INT32_MAX)
        ++q->late;
    notify_and_unlock(q);
    return rc;
}

int file_ring(struct file_queue *q, const uk_syscall_req_t *req)
{
    host_lock(&q->lock);
    int rc = 0;
    if (q->stopping || host_stopping(q->ctx)) {
        rc = -108;
    } else if (req->output || req->len) {
        if (q->ring)
            rc = -16;
        else if (!host_ring_valid(req, sizeof(*q->ring)))
            rc = -22;
        else
            q->ring = req->output;
    } else if (!q->ring) {
        rc = -22;
    } else {
        host_ring_exchange(&q->ring->state.waiting, 0);
        fill_ring(q, NULL, false);
    }
    notify_and_unlock(q);
    return rc;
}

int32_t uk_host_file_gate(void *opaque, uint32_t mode)
{
    struct host_context *ctx = opaque;
    if (!ctx || !ctx->files || mode > UK_FILE_HOLD_IRQ)
        return -22;
#ifndef __linux__
    if (mode == UK_FILE_HOLD_IRQ)
        return -95;
#endif
#ifndef _WIN32
    if (mode == UK_FILE_AFTER_SUBMISSION)
        return -95;
#endif
    struct file_queue *q = ctx->files;
    host_lock(&q->lock);
    if (mode && q->stopping) {
        host_unlock(&q->lock);
        return -108;
    }
    if (mode == UK_FILE_TEST_PRESSURE) {
        int rc = q->requests.first ? -22 : 0;
        if (!rc)
            q->pressure = true;
        host_unlock(&q->lock);
        return rc;
    }
    bool release = q->gate && !mode;
    if (!q->gate && mode)
        host_retain(ctx);
    if (q->gate == UK_FILE_BEFORE_DELIVERY && mode != q->gate && q->inflight) {
        q->service = true;
        schedule(q);
    }
    bool flush = q->gate == UK_FILE_HOLD_IRQ && mode != q->gate;
    q->gate = mode;
    wake(q);
    if (flush)
        notify_and_unlock(q);
    else
        host_unlock(&q->lock);
    if (release)
        host_put(ctx);
    return 0;
}

int32_t uk_host_file_fail_start(void *opaque, int32_t error)
{
    struct host_context *ctx = opaque;
    if (!ctx || !ctx->files || error > 0 || error == -11 || error < -4095)
        return -22;
    struct file_queue *q = ctx->files;
    host_lock(&q->lock);
    int rc = q->requests.first ? -22 : 0;
    if (!rc)
        q->fail_start = error;
    host_unlock(&q->lock);
    return rc;
}

int32_t uk_host_file_inspect(void *opaque, uint32_t metric)
{
    struct host_context *ctx = opaque;
    if (ctx && metric == UK_FILE_HANDLE_PEAK)
        return host_handle_peak(ctx);
    if (!ctx || metric > UK_FILE_CANCEL_LATE)
        return -22;
    struct file_queue *q = ctx->files;
    if (!q)
        return 0;
    host_lock(&q->lock);
    unsigned done = q->done.count + (q->ring ? host_ring_count(&q->ring->state) : 0);
    int32_t values[] = {
        q->starts, (int32_t)q->queued.count, (int32_t)q->running, (int32_t)done,
        (int32_t)q->gated, q->full, q->canceled, q->discarded, (int32_t)q->export_count,
        q->pressure ? FILE_TEST_SLOTS : FILE_SLOTS,
        q->pressure ? FILE_TEST_THREADS : FILE_TOTAL_WORKERS,
        (int32_t)(q->queued.count + q->running + done + q->deferred),
        (int32_t)q->workers, (int32_t)q->live, (int32_t)q->closing, (int32_t)q->inflight,
        q->early, q->cancellations, q->packets,
        [UK_FILE_BACKLOG] = (int32_t)q->done.count, [UK_FILE_CANCEL_LATE] = q->late
    };
    host_unlock(&q->lock);
    return values[metric];
}
