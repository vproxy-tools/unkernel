/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include "../native.h"
#include <stdlib.h>
#include <string.h>

static int validate_path(const struct uk_file_target *t)
{
    if (!t->path_len || !t->path)
        return -22;
    if (t->path_len > UK_FILE_MAX_PATH)
        return -36;
    const char *path = t->path;
    size_t n = (size_t)t->path_len;
    if (memchr(path, 0, n))
        return -22;
    if (*path == '/' || !t->dir_token)
        return -22;
#ifdef _WIN32
    if (memchr(path, '\\', n) || memchr(path, ':', n))
        return -22;
#endif
    /* Only CHDIR can request a single checked parent step. */
    for (size_t i = 0; i < n;) {
        size_t start = i;
        while (i < n && path[i] != '/')
            ++i;
        if (i - start == 2 && !memcmp(path + start, "..", 2) && n != 2)
            return -13;
        ++i;
    }
    return 0;
}

int file_validate_target(const struct uk_file_target *t, uint32_t op)
{
    if (t->target_kind == UK_HOST_FILE_TARGET_EXPORT)
        return op == UK_HOST_FILE_OP_OPEN && t->token && !t->dir_token &&
               !t->path && !t->path_len ? 0 : -22;
    if (t->target_kind == UK_HOST_FILE_TARGET_TOKEN) {
        if (op == UK_HOST_FILE_OP_OPEN || op == UK_HOST_FILE_OP_CREATE ||
            op == UK_HOST_FILE_OP_READLINK || op == UK_HOST_FILE_OP_MKDIR ||
            op == UK_HOST_FILE_OP_SYMLINK || op == UK_HOST_FILE_OP_LINK ||
            op == UK_HOST_FILE_OP_UNLINK || op == UK_HOST_FILE_OP_RENAME ||
            t->dir_token || t->path || t->path_len)
            return -22;
        return !t->token ? -9 : 0;
    }
    if (t->target_kind != UK_HOST_FILE_TARGET_PATH || t->token ||
        op == UK_HOST_FILE_OP_CLOSE || op == UK_HOST_FILE_OP_READ ||
        op == UK_HOST_FILE_OP_WRITE || op == UK_HOST_FILE_OP_FSYNC ||
        op == UK_HOST_FILE_OP_READDIR || op == UK_HOST_FILE_OP_STATFS ||
        op == UK_HOST_FILE_OP_FALLOCATE)
        return -22;
    if (op == UK_HOST_FILE_OP_GETCWD)
        return -22;
    if (op != UK_HOST_FILE_OP_CHDIR && t->path_len == 2 && t->path && !memcmp(t->path, "..", 2))
        return -13;
    return validate_path(t);
}

static int validate(struct host_context *ctx, const uk_syscall_req_t *req, uint32_t op)
{
    if (!ctx || !req || req->size != sizeof(*req) || req->group != UK_SYSCALL_FILE ||
        req->op != op || req->token ||
        (req->input != NULL) != (op == UK_HOST_FILE_OP_WRITE || op == UK_HOST_FILE_OP_UTIMENS))
        return -22;
    if (!ctx->files)
        return -95;
    bool output = op == UK_HOST_FILE_OP_READ || op == UK_HOST_FILE_OP_READDIR;
    bool io = output || op == UK_HOST_FILE_OP_WRITE;
    if (!!req->file_buffer.release != io || !!req->file_buffer.handle != io)
        return -22;
    uk_syscall_req_t allowed = {0};
    if (op != UK_HOST_FILE_OP_RING && op != UK_HOST_FILE_OP_CANCEL) {
        unsigned count = (op == UK_HOST_FILE_OP_RENAME || op == UK_HOST_FILE_OP_LINK) ? 2 : 1;
        for (unsigned i = 0; i < count; ++i) {
            int rc = file_validate_target(&req->args.file.target[i], op);
            if (rc)
                return rc;
            allowed.args.file.target[i] = req->args.file.target[i];
        }
    }
    uint32_t flags = req->args.file.flags;
    if (req->args.file.target[0].target_kind == UK_HOST_FILE_TARGET_EXPORT &&
        flags != UK_FILE_DIRECTORY)
        return -22;
    if (op == UK_HOST_FILE_OP_OPEN || op == UK_HOST_FILE_OP_CREATE) {
        uint32_t supported = UK_FILE_DIRECTORY | UK_FILE_NOFOLLOW | UK_FILE_NONBLOCK |
                             UK_FILE_WRITE | UK_FILE_RDWR | UK_FILE_TRUNCATE |
                             UK_FILE_APPEND | UK_FILE_EXCL | UK_FILE_SYNC | UK_FILE_DSYNC;
        if (op == UK_HOST_FILE_OP_CREATE) {
            if (!(flags & UK_FILE_CREATE) || (flags & UK_FILE_DIRECTORY) ||
                req->args.file.mode > 07777)
                return -22;
            supported |= UK_FILE_CREATE;
            allowed.args.file.mode = req->args.file.mode;
            allowed.args.file.uid = req->args.file.uid;
            allowed.args.file.gid = req->args.file.gid;
        }
        if ((flags & UK_FILE_WRITE) && (flags & UK_FILE_RDWR))
            return -22;
        if (flags & ~supported)
            return -95;
        allowed.args.file.flags = flags;
    } else if (op == UK_HOST_FILE_OP_ACCESS) {
        if (req->args.file.mode > 7 || req->args.file.flags & ~(UK_FILE_NOFOLLOW | UK_FILE_EACCESS))
            return -22;
        allowed.args.file.flags = req->args.file.flags;
        allowed.args.file.mode = req->args.file.mode;
    } else if (op == UK_HOST_FILE_OP_STAT || op == UK_HOST_FILE_OP_CHMOD ||
               op == UK_HOST_FILE_OP_CHOWN || op == UK_HOST_FILE_OP_UTIMENS) {
        allowed.args.file.flags = flags & UK_FILE_NOFOLLOW;
        if (op == UK_HOST_FILE_OP_CHMOD) {
            allowed.args.file.mode = req->args.file.mode & 07777;
        } else if (op == UK_HOST_FILE_OP_CHOWN) {
            allowed.args.file.uid = req->args.file.uid;
            allowed.args.file.gid = req->args.file.gid;
        }
    } else if (op == UK_HOST_FILE_OP_MKDIR) {
        allowed.args.file.mode = req->args.file.mode & 07777;
        allowed.args.file.uid = req->args.file.uid;
        allowed.args.file.gid = req->args.file.gid;
    } else if (op == UK_HOST_FILE_OP_SYMLINK) {
        const struct uk_file_target *text = &req->args.file.target[1];
        if (text->target_kind != UK_HOST_FILE_TARGET_LINK_TEXT || text->token || text->dir_token ||
            !text->path || !text->path_len || text->path_len > UK_FILE_MAX_PATH ||
            memchr(text->path, 0, (size_t)text->path_len))
            return -22;
#ifdef _WIN32
        if (flags != UK_FILE_TYPED_LINK && flags != (UK_FILE_TYPED_LINK | UK_FILE_DIRECTORY))
            return -22;
        allowed.args.file.flags = flags;
#endif
        allowed.args.file.target[1] = *text;
    } else if (op == UK_HOST_FILE_OP_UNLINK) {
        allowed.args.file.flags = flags & UK_FILE_DIRECTORY;
    } else if (op == UK_HOST_FILE_OP_RENAME) {
        if (flags && flags != UK_FILE_NOREPLACE && flags != UK_FILE_EXCHANGE)
            return -22;
        allowed.args.file.flags = flags;
    } else if (op == UK_HOST_FILE_OP_FALLOCATE) {
        if (req->args.file.offset > INT64_MAX || !req->args.file.input_len ||
            req->args.file.input_len > INT64_MAX - req->args.file.offset ||
            (flags && flags != UK_FILE_PUNCH_HOLE && flags != UK_FILE_LIMIT))
            return -22;
        allowed.args.file.offset = req->args.file.offset;
        allowed.args.file.input_len = req->args.file.input_len;
        allowed.args.file.flags = flags;
        if (flags & UK_FILE_LIMIT)
            allowed.args.file.limit = req->args.file.limit;
    } else if (op == UK_HOST_FILE_OP_FSYNC) {
        allowed.args.file.flags = flags & UK_FILE_DSYNC;
    } else if (op == UK_HOST_FILE_OP_READ || op == UK_HOST_FILE_OP_READDIR ||
               op == UK_HOST_FILE_OP_WRITE || op == UK_HOST_FILE_OP_TRUNCATE) {
        if (req->args.file.offset > INT64_MAX)
            return -22;
        allowed.args.file.offset = req->args.file.offset;
        if (op == UK_HOST_FILE_OP_WRITE) {
            if ((flags & UK_FILE_UPDATE_POS) && !(flags & UK_FILE_APPEND))
                return -22;
            allowed.args.file.flags = flags & (UK_FILE_APPEND | UK_FILE_UPDATE_POS |
                                               UK_FILE_SYNC | UK_FILE_DSYNC | UK_FILE_LIMIT);
            allowed.args.file.limit = req->args.file.limit;
            allowed.args.file.input_len = req->args.file.input_len;
        } else if (op == UK_HOST_FILE_OP_TRUNCATE) {
            allowed.args.file.flags = flags & UK_FILE_LIMIT;
            allowed.args.file.limit = req->args.file.limit;
        }
    }
    if (memcmp(&allowed.args, &req->args, sizeof(req->args)))
        return -22;
    if (op == UK_HOST_FILE_OP_RING)
        return req->request_id ? -22 : 0;
    if (!req->request_id || !!req->output != output)
        return -22;
    switch (op) {
    case UK_HOST_FILE_OP_READ:
    case UK_HOST_FILE_OP_WRITE:
        return req->len && req->len <= UK_FILE_MAX_IO &&
               (!req->args.file.input_len || req->args.file.input_len >= req->len) ? 0 : -22;
    case UK_HOST_FILE_OP_READDIR:
        return req->len >= UK_FILE_DIR_MIN && req->len <= UK_FILE_MAX_IO ? 0 : -22;
    case UK_HOST_FILE_OP_READLINK:
        return req->len && req->len <= UK_FILE_MAX_PATH ? 0 : -22;
    case UK_HOST_FILE_OP_STAT:
        return req->len == sizeof(struct uk_file_stat) ? 0 : -22;
    case UK_HOST_FILE_OP_STATFS:
        return req->len == sizeof(struct uk_file_statfs) ? 0 : -22;
    case UK_HOST_FILE_OP_UTIMENS:
        return req->len == sizeof(struct uk_file_utimens) ? 0 : -22;
    case UK_HOST_FILE_OP_GETCWD:
        return req->len <= UK_FILE_MAX_INLINE ? 0 : -22;
    default:
        return req->len ? -22 : 0;
    }
}

static int submit(struct host_context *ctx, uk_syscall_req_t *req, uint32_t op)
{
    int rc = validate(ctx, req, op);
    return rc ? rc : file_submit(ctx->files, req);
}

#define FILE_CALL(name, op) \
    int64_t uk_host_file_##name(void *ctx, uk_syscall_req_t *req) \
    { return submit(ctx, req, UK_HOST_FILE_OP_##op); }

FILE_CALL(open, OPEN)
FILE_CALL(create, CREATE)
FILE_CALL(close, CLOSE)
FILE_CALL(read, READ)
FILE_CALL(write, WRITE)
FILE_CALL(truncate, TRUNCATE)
#ifdef __linux__
FILE_CALL(fallocate, FALLOCATE)
#endif
FILE_CALL(fsync, FSYNC)
FILE_CALL(readdir, READDIR)
FILE_CALL(stat, STAT)
FILE_CALL(readlink, READLINK)
FILE_CALL(access, ACCESS)
FILE_CALL(chmod, CHMOD)
FILE_CALL(chown, CHOWN)
FILE_CALL(mkdir, MKDIR)
FILE_CALL(symlink, SYMLINK)
FILE_CALL(unlink, UNLINK)
FILE_CALL(rename, RENAME)
FILE_CALL(link, LINK)
FILE_CALL(statfs, STATFS)
FILE_CALL(utimens, UTIMENS)
FILE_CALL(chdir, CHDIR)
FILE_CALL(getcwd, GETCWD)

int64_t uk_host_file_cancel(void *opaque, uk_syscall_req_t *req)
{
    struct host_context *ctx = opaque;
    int rc = validate(ctx, req, UK_HOST_FILE_OP_CANCEL);
    return rc ? rc : file_cancel(ctx->files, req->request_id);
}

int64_t uk_host_file_ring(void *opaque, uk_syscall_req_t *req)
{
    struct host_context *ctx = opaque;
    int rc = validate(ctx, req, UK_HOST_FILE_OP_RING);
    return rc ? rc : file_ring(ctx->files, req);
}

/* Return only the suffix of the current directory under the same pinned
 * export. An external move must never turn a stale name into authority. */
static int relative_name(struct file_queue *q, const struct file_export *root,
                         host_file_t dir, char *path)
{
    char prefix[UK_FILE_MAX_INLINE];
    int rc = file_getcwd(root->fd, prefix);
    if (!rc)
        rc = file_getcwd(dir, path);
    if (rc)
        return rc;
    size_t n = strlen(prefix);
    while (n && prefix[n - 1] == '/')
        --n;
    if (strncmp(path, prefix, n) || (path[n] && path[n] != '/'))
        return -116;
    n += path[n] == '/';
    memmove(path, path + n, strlen(path + n) + 1);
    /* Detached tmpfs paths in /proc/self/fd are relative to the mount.
     * Check identity from the pinned export, never the host's /. */
    return file_verify_directory(q, root->fd, path, dir);
}

/* A stable object, including the eventual CLOSE, is allocated before
 * the OS open. Keep the token private until its completion is published. */
static int open_object(struct file_queue *q, struct file_job *job, host_file_t base)
{
    struct file_object *o = calloc(1, sizeof(*o));
    if (!o)
        return -12;
    int rc = host_reserve(q->ctx, 1, &o->token);
    if (rc) {
        free(o);
        return rc;
    }
    o->root = job->root;
    o->flags = job->flags;
    o->handles = 1;
#ifdef _WIN32
    o->append_fd = HOST_FILE_INVALID;
    o->ea_fd = HOST_FILE_INVALID;
#endif
    if (host_mutex_init(&o->io_lock)) {
        rc = -12;
    } else {
        bool parent = job->path && !strcmp(job->path, "..");
        if (parent && !file_same(base, o->root->fd))
            rc = -13;
        else
            rc = file_open(q, base, job, o);
        if (!rc && o->directory) {
            bool at_root = !file_same(o->fd, o->root->fd);
            if (parent && !at_root) {
                char path[UK_FILE_MAX_INLINE];
                if (relative_name(q, o->root, o->fd, path)) {
                    file_close_object(q, o);
                    free(o);
                    return -116;
                }
            }
            job->result.flags = UK_FILE_DIRECTORY |
                (at_root ? UK_FILE_AT_ROOT : 0) |
                (o->root->read_only ? UK_FILE_READ_ONLY : 0);
#ifdef _WIN32
            if (!job->ref)
                job->result.flags |= UK_FILE_TYPED_LINK;
#endif
        }
        if (rc)
            host_mutex_destroy(&o->io_lock);
    }
    if (rc)
        host_release(q->ctx, o->handles);
    host_lock(&q->lock);
    if (rc) {
        free(o);
    } else {
        host_insert(&q->objects, &o->node, o->token);
        o->enumerable = o->directory && job->op == UK_HOST_FILE_OP_OPEN;
        ++q->live;
        job->result.token = o->token;
        if (o->root->native_exec)
            job->result.flags |= UK_FILE_NATIVE_EXEC;
    }
    host_unlock(&q->lock);
    return rc;
}

/* One platform cursor per independently opened directory. A prefetched
 * record that does not fit stays here until its complete handoff. */
struct file_cursor {
    uint64_t position;
    bool restart;
    struct uk_file_dirent next;
    char name[UK_FILE_MAX_PATH + 1];
};

static int directory_batch(struct file_queue *q, struct file_job *job)
{
    struct file_object *o = job->ref;
    if (!o->cursor) {
        o->cursor = calloc(1, sizeof(*o->cursor));
        if (!o->cursor)
            return -12;
    }
    struct file_cursor *c = o->cursor;
    /* Replay ordinal cookies by scanning to the requested entry or EOF. */
    if (c->restart || job->offset < c->position || (!job->offset && o->dir_state)) {
        int rc = o->dir_state ? file_dir_rewind(q, o) : 0;
        if (rc)
            return rc;
        c->restart = false;
        c->position = 0;
        c->next.name_len = 0;
    }
    uint32_t used = 0;
    int rc = 0;
    while (used < job->capacity) {
        host_lock(&q->lock);
        bool stopping = q->stopping, canceled = job->cancel_requested;
        host_unlock(&q->lock);
        if (stopping)
            return -108;
        if (canceled)
            return used ? (int)used : -125;
        if (!c->next.name_len) {
            c->next = (struct uk_file_dirent){0};
            rc = file_dir_next(q, o, &c->next, c->name);
            if (rc <= 0)
                break;
        }
        uint32_t n = c->next.name_len;
        if (!n || n > UK_FILE_DIR_MIN - sizeof(c->next)) {
            rc = n ? -36 : -5;
            break;
        }
        if (c->position == INT64_MAX) {
            rc = -75;
            break;
        }
        if (c->position >= job->offset) {
            uint32_t size = (uint32_t)sizeof(c->next) + ((n + 7U) & ~7U);
            if (size > job->capacity - used)
                break;
            char *p = job->data + used;
            c->next.cookie = c->position + 1;
            memcpy(p, &c->next, sizeof(c->next));
            memcpy(p + sizeof(c->next), c->name, n);
            memset(p + sizeof(c->next) + n, 0, size - sizeof(c->next) - n);
            used += size;
        }
        ++c->position;
        c->next.name_len = 0;
    }
    if (rc < 0) {
        /* A failed lookup may already have advanced the native stream. */
        c->restart = true;
        if (!used)
            return rc;
    }
    return (int)used;
}

int file_close_object(struct file_queue *q, struct file_object *o)
{
    host_mutex_destroy(&o->io_lock);
    free(o->cursor);
    int rc = 0;
#ifdef _WIN32
    rc = file_close_extra(o);
#endif
    int closed = o->dir_state ? file_dir_close(q, o) : file_close(o->fd);
    host_release(q->ctx, o->handles);
    return rc ? rc : closed;
}

static int getcwd_object(struct file_queue *q, struct file_job *job, host_file_t fd)
{
    int rc = relative_name(q, job->root, fd, job->data);
    if (rc)
        return rc;
    size_t len = strlen(job->data) + 1;
    if (len > job->capacity)
        return -34; /* ERANGE */
    job->result.data_len = (uint32_t)len;
    return (int)len;
}

static int execute_at(struct file_queue *q, struct file_job *job, host_file_t base,
                      host_file_t dest)
{
    switch (job->op) {
    case UK_HOST_FILE_OP_OPEN:
    case UK_HOST_FILE_OP_CREATE:
    case UK_HOST_FILE_OP_CHDIR:
        return open_object(q, job, base);
    case UK_HOST_FILE_OP_GETCWD:
        return getcwd_object(q, job, base);
    case UK_HOST_FILE_OP_ACCESS:
        return file_access(q, base, job->path, job->flags, job->mode);
    case UK_HOST_FILE_OP_CHMOD:
    case UK_HOST_FILE_OP_CHOWN:
        return file_setattr(q, base, job);
    case UK_HOST_FILE_OP_SYMLINK:
        return file_symlink(q, base, job);
    case UK_HOST_FILE_OP_MKDIR:
        return file_mkdir(q, base, job);
    case UK_HOST_FILE_OP_UNLINK:
        return file_unlink(q, base, job);
    case UK_HOST_FILE_OP_RENAME: {
        return file_rename(q, base, dest, job);
    }
    case UK_HOST_FILE_OP_LINK:
        return file_link(q, base, dest, job);
    case UK_HOST_FILE_OP_STATFS: {
        struct uk_file_statfs sf = {0};
        int rc = file_statfs(q, base, &sf);
        if (!rc) {
            memcpy(job->data, &sf, sizeof(sf));
            job->result.data_len = sizeof(sf);
        }
        return rc;
    }
    case UK_HOST_FILE_OP_UTIMENS:
        return file_utimens(q, base, job);
    case UK_HOST_FILE_OP_READ:
        return file_read(q, job, base);
    case UK_HOST_FILE_OP_WRITE: {
#ifdef _WIN32
        /* Positioned IO uses the independent overlapped handle. */
        if (!(job->flags & UK_FILE_UPDATE_POS))
            return file_write(q, job, base);
#endif
        host_lock(&job->ref->io_lock);
        int rc = file_write(q, job, base);
        host_unlock(&job->ref->io_lock);
        return rc;
    }
    case UK_HOST_FILE_OP_TRUNCATE:
        return file_truncate(q, job, base, job->path, job->offset);
#ifdef __linux__
    case UK_HOST_FILE_OP_FALLOCATE:
        return file_fallocate(job, base);
#endif
    case UK_HOST_FILE_OP_FSYNC:
        return file_fsync(q, job->ref, (job->flags & UK_FILE_DSYNC) != 0);
    case UK_HOST_FILE_OP_READDIR: {
        host_lock(&job->ref->io_lock);
        int rc = directory_batch(q, job);
        host_unlock(&job->ref->io_lock);
        return rc;
    }
    case UK_HOST_FILE_OP_STAT: {
        struct uk_file_stat stat = {0};
        int rc = file_stat(q, job->root, base, job->path, job->flags, &stat, job->path ? NULL : job->ref);
        if (!rc) {
            memcpy(job->data, &stat, sizeof(stat));
            job->result.data_len = sizeof(stat);
        }
        return rc;
    }
    case UK_HOST_FILE_OP_READLINK: {
        char link[UK_FILE_MAX_PATH + 1];
        int rc = file_readlink(q, base, job->path, link, job->capacity);
        if (rc > 0) {
            if ((uint32_t)rc > job->capacity)
                return -5;
            memcpy(job->data, link, (size_t)rc);
            job->result.data_len = (uint32_t)rc;
        }
        return rc;
    }
    case UK_HOST_FILE_OP_CLOSE: {
        int rc = file_close_object(q, job->ref);
        host_lock(&q->lock);
        job->ref->fd = HOST_FILE_INVALID;
        --q->live;
        host_unlock(&q->lock);
        return rc;
    }
    default:
        return -95;
    }
}

int file_execute(struct file_queue *q, struct file_job *job)
{
    host_file_t origin = job->ref ? job->ref->fd : job->root->fd;
    host_file_t second = job->ref2 ? job->ref2->fd : HOST_FILE_INVALID;
    host_file_t base = origin, dest = second;
    int rc = 0;
#ifndef _WIN32
    if (job->path)
        rc = file_pin_parent(q, &base, &job->path, job->op, job->flags);
    if (!rc && (job->op == UK_HOST_FILE_OP_RENAME || job->op == UK_HOST_FILE_OP_LINK))
        rc = file_pin_parent(q, &dest, &job->path2, job->op, job->flags);
#endif
    if (!rc)
        rc = execute_at(q, job, base, dest);
    if (base != origin) {
        file_close(base);
        host_release(q->ctx, 1);
    }
    if (dest != second) {
        file_close(dest);
        host_release(q->ctx, 1);
    }
    return rc;
}
