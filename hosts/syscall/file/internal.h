/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "../internal.h"

enum {
    FILE_TOTAL_WORKERS = 128,
    FILE_CHUNK_SLOTS = 128,
    FILE_MAX_CHUNKS = 32,
    FILE_SLOTS = FILE_CHUNK_SLOTS * FILE_MAX_CHUNKS
};

#ifdef _WIN32
typedef HANDLE host_file_t;
#define FILE_DEFERRED INT32_MIN
#else
typedef int host_file_t;
#endif
#define HOST_FILE_INVALID ((host_file_t)(intptr_t)-1)

#ifndef _WIN32
#define ROOTLESS_CRED_BUCKETS 64

struct rootless_cred_entry {
    struct rootless_cred_entry *next;
    uint64_t dev, ino;
    uint32_t uid, gid, mode;
};
#endif

struct file_export {
    uint64_t id;
    host_file_t fd;
    bool read_only, native_exec, rootless_map;
#ifndef _WIN32
    bool cred_lock_init, xattr_unsupported;
    host_mutex_t cred_lock;
    struct rootless_cred_entry *cred_buckets[ROOTLESS_CRED_BUCKETS];
#endif
};

/* A zero request ID indicates a free slot. READ/WRITE/READDIR borrow only the
 * retained payload until native I/O ends. Ring entries own no payload reference. */
struct file_job {
    struct host_node node;
    struct file_job *next, *prev;
    bool queued, cancel_requested, size_active;
    struct uk_file_completion result;
    uint32_t op, flags, mode, uid, gid, capacity;
    uint64_t offset, limit, input_len;
    struct file_object *ref, *ref2;
    struct file_export *root;
    const char *path, *path2;
    char *data;
    struct uk_file_buffer buffer;
    struct uk_file_utimens utimens;
#ifdef _WIN32
    OVERLAPPED ov;
    bool outstanding, submitting, arrived, canceling, canceled, held;
    int io_result;
#endif
};

static inline bool file_changes_size(const struct file_job *job)
{
    return job->op == UK_HOST_FILE_OP_WRITE || job->op == UK_HOST_FILE_OP_TRUNCATE ||
           job->op == UK_HOST_FILE_OP_FALLOCATE ||
           ((job->op == UK_HOST_FILE_OP_OPEN || job->op == UK_HOST_FILE_OP_CREATE) &&
            (job->flags & UK_FILE_TRUNCATE));
}

/* The slot and close job are reserved together. The descriptor becomes
 * usable when its token is published in the ring. */
struct file_object {
    struct host_node node;
    struct file_export *root;
    uint64_t token;
    host_file_t fd;
#ifdef _WIN32
    host_file_t append_fd;
    host_file_t ea_fd;
    bool ea_writable;
#endif
    uint32_t flags;
    bool fifo, directory, enumerable, published, closing;
    unsigned refs, handles;
    struct file_job close;
    /* Workers serialize directory cursors and append position queries.
     * CLOSE runs only after all operations have returned. */
    host_mutex_t io_lock;
    struct file_cursor *cursor;
    void *dir_state;
};

struct file_list {
    unsigned count;
    struct file_job *head, *tail;
};

struct file_queue {
#ifdef __linux__
    struct ipc_monitor *ipc;
#endif
    struct host_context *ctx;
    host_mutex_t lock;
    host_cond_t changed;
    bool stopping, pending, batch_pending, need_space, size_exclusive;
    unsigned size_active;
    struct file_job *slot_chunks[FILE_MAX_CHUNKS];
    char **buffer_chunks[FILE_MAX_CHUNKS];
    unsigned chunk_count;
    struct file_queue *ready_next;
    unsigned tickets, assigned;
    bool joined, service, pressure;
    struct host_map objects, requests;
    struct uk_file_ring *ring;
    struct file_list queued, done;
    unsigned workers, running, live, closing, deferred;
    unsigned inflight;
    int32_t early, cancellations, packets;
    struct file_export *exports;
    uint32_t export_count;
    int32_t starts, fail_start, full, canceled, discarded, late;
    uint32_t gate, gated;
};

int file_validate_target(const struct uk_file_target *t, uint32_t op);
#ifdef __linux__
void file_ipc_stop(struct file_queue *q);
void file_ipc_destroy(struct file_queue *q);
void file_ipc_mode(struct file_export *exp, int base, const char *leaf, uk_syscall_req_t *req);
#endif
int file_open_root(const char *path, host_file_t *out);
int file_getcwd(host_file_t fd, char *path);
int file_verify_directory(struct file_queue *q, host_file_t root, const char *path, host_file_t dir);
int file_same(host_file_t a, host_file_t b);
int file_pin_parent(struct file_queue *q, host_file_t *base, const char **path,
                    uint32_t op, uint32_t flags);
int file_open(struct file_queue *q, host_file_t base, struct file_job *job, struct file_object *o);
int file_access(struct file_queue *q, host_file_t base, const char *path,
                uint32_t flags, uint32_t mode);
int file_close(host_file_t fd);
int file_close_object(struct file_queue *q, struct file_object *o);
int file_dir_next(struct file_queue *q, struct file_object *o,
                  struct uk_file_dirent *entry, char *name);
int file_dir_rewind(struct file_queue *q, struct file_object *o);
int file_dir_close(struct file_queue *q, struct file_object *o);
int file_stat(struct file_queue *q, struct file_export *exp, host_file_t base,
              const char *path, uint32_t flags, struct uk_file_stat *out,
              struct file_object *o);
int file_readlink(struct file_queue *q, host_file_t base, const char *path,
                  char *out, uint32_t capacity);
int file_read(struct file_queue *q, struct file_job *job, host_file_t fd);
int file_write(struct file_queue *q, struct file_job *job, host_file_t fd);
int file_truncate(struct file_queue *q, struct file_job *job,
                  host_file_t base, const char *path, uint64_t size);
#ifdef __linux__
int file_fallocate(struct file_job *job, host_file_t fd);
#endif
int file_fsync(struct file_queue *q, struct file_object *o, bool data_only);
int file_setattr(struct file_queue *q, host_file_t base, struct file_job *job);
int file_symlink(struct file_queue *q, host_file_t base, struct file_job *job);
int file_mkdir(struct file_queue *q, host_file_t base, struct file_job *job);
int file_unlink(struct file_queue *q, host_file_t base, struct file_job *job);
int file_rename(struct file_queue *q, host_file_t base, host_file_t dest, struct file_job *job);
int file_link(struct file_queue *q, host_file_t base, host_file_t dest, struct file_job *job);
int file_statfs(struct file_queue *q, host_file_t base, struct uk_file_statfs *out);
int file_utimens(struct file_queue *q, host_file_t base, struct file_job *job);
void file_append_gate(struct file_queue *q, struct file_job *job);
#ifdef _WIN32
int file_close_extra(struct file_object *o);
int file_cancel_io(struct file_queue *q, struct file_job *job);
void file_complete(struct file_queue *q, struct file_job *job, int rc);
bool file_take_irq(struct host_context *ctx);
void file_submission_gate(struct file_queue *q);
#endif
int file_execute(struct file_queue *q, struct file_job *job);
int file_submit(struct file_queue *q, const uk_syscall_req_t *req);
int file_cancel(struct file_queue *q, uint64_t id);
int file_ring(struct file_queue *q, const uk_syscall_req_t *req);
