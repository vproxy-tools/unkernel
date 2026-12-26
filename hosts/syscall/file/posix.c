/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "internal.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#include <sys/uio.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif
#endif
#include <unistd.h>
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif

static int file_error(void)
{
    switch (errno) {
    case EPERM: return -1;
    case ENOENT: return -2;
    case EINTR: return -4;
    case ENXIO: return -6;
    case EBADF: return -9;
    case EAGAIN: return -11;
    case ENOMEM: return -12;
    case EACCES: return -13;
    case EBUSY: return -16;
    case EEXIST: return -17;
    case EXDEV: return -18;
    case ENODEV: return -19;
    case ENOTDIR: return -20;
    case EISDIR: return -21;
    case EINVAL: return -22;
    case ENFILE: return -23;
    case EMFILE: return -24;
    case ETXTBSY: return -26;
    case EFBIG: return -27;
    case ENOSPC: return -28;
    case EROFS: return -30;
    case EMLINK: return -31;
    case ERANGE:
    case ENAMETOOLONG: return -36;
    case ENOTEMPTY: return -39;
    case ELOOP: return -40;
    case EOVERFLOW: return -75;
    case EOPNOTSUPP: return -95;
#if ENOTSUP != EOPNOTSUPP
    case ENOTSUP: return -95;
#endif
    case ESTALE: return -116;
    case EDQUOT: return -122;
    default: return -5;
    }
}

#ifdef __linux__
#define SEARCH_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define SEARCH_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

int file_open_root(const char *path, host_file_t *out)
{
    *out = open(path, SEARCH_FLAGS);
    return *out < 0 ? file_error() : 0;
}

int file_same(int a, int b)
{
    struct stat left, right;
    if (fstat(a, &left) || fstat(b, &right))
        return file_error();
    return left.st_dev == right.st_dev && left.st_ino == right.st_ino ? 0 : -116;
}

/* Each step opens one component only. The final operation gets a pinned
 * parent and a single leaf without a trailing slash (which would let the
 * kernel follow a final symlink despite O_NOFOLLOW). */
int file_pin_parent(struct file_queue *q, int *base, const char **path, uint32_t op, uint32_t flags)
{
    int start = *base;
    const char *p = *path;
    struct stat st;
    for (;;) {
        size_t n = strcspn(p, "/");
        const char *next = p + n;
        while (*next == '/')
            ++next;
        char leaf[UK_FILE_MAX_INLINE];
        memcpy(leaf, p, n);
        leaf[n] = 0;
        if (!*next) {
            if (p[n] && op != UK_HOST_FILE_OP_MKDIR) {
                if (fstatat(*base, leaf, &st, AT_SYMLINK_NOFOLLOW))
                    return file_error();
                if (!S_ISDIR(st.st_mode))
                    return S_ISLNK(st.st_mode) ? -40 : -20;
            }
            *path = p;
            if (p[n])
                ((char *)p)[n] = 0; /* private job buffer */
            if (op == UK_HOST_FILE_OP_ACCESS && !(flags & UK_FILE_NOFOLLOW) &&
                !fstatat(*base, leaf, &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode))
                return -40;
            return 0;
        }
        uint64_t generation;
        int rc = host_reserve(q->ctx, 1, &generation);
        if (rc)
            return rc;
        int fd = openat(*base, leaf, SEARCH_FLAGS | O_NOFOLLOW);
        if (fd < 0) {
            rc = file_error();
            if (!fstatat(*base, leaf, &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode))
                rc = -40;
            host_release(q->ctx, 1);
            return rc;
        }
        if (*base != start) {
            close(*base);
            host_release(q->ctx, 1);
        }
        *base = fd;
        p = next;
    }
}

int file_verify_directory(struct file_queue *q, int root, const char *path, int dir)
{
    int base = root;
    if (!*path)
        return file_same(root, dir);
    int rc = file_pin_parent(q, &base, &path, UK_HOST_FILE_OP_CHDIR, 0);
    if (!rc) {
        int fd = openat(base, path, SEARCH_FLAGS | O_NOFOLLOW);
        if (fd < 0)
            rc = file_error();
        else {
            rc = file_same(fd, dir);
            close(fd);
        }
    }
    if (base != root) {
        close(base);
        host_release(q->ctx, 1);
    }
    return rc;
}

int file_getcwd(host_file_t fd, char *path)
{
#ifdef __APPLE__
    if (fcntl(fd, F_GETPATH, path) < 0)
        return file_error();
#else
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, UK_FILE_MAX_PATH + 1);
    if (n < 0)
        return file_error();
    if (n > (ssize_t)UK_FILE_MAX_PATH)
        return -36;
    path[n] = 0;
#endif
    /* A removed directory can still have a printable fd name. Check
     * identity so a replacement at that name cannot masquerade as cwd. */
    struct stat held, named;
    if (fstat(fd, &held) || stat(path, &named))
        return file_error();
    if (!held.st_nlink || held.st_dev != named.st_dev || held.st_ino != named.st_ino)
        return -2;
    return 0;
}

int file_access(struct file_queue *q, host_file_t base, const char *path,
                uint32_t flags, uint32_t mode)
{
    (void)q;
    int at = flags & UK_FILE_EACCESS ? AT_EACCESS : 0;
    at |= AT_SYMLINK_NOFOLLOW;
#if defined(__APPLE__) && TARGET_OS_IOS
    /* iOS denies native execution in the app's data directory. The
     * guest reads ELF bytes and executes them in kwemu. For app-owned
     * regular files require owner execute permission and real read
     * access. Leave directory search and other owners to the OS. */
    if (mode & X_OK) {
        struct stat st;
        if (path ? fstatat(base, path, &st, AT_SYMLINK_NOFOLLOW) : fstat(base, &st))
            return file_error();
        if (S_ISREG(st.st_mode) && st.st_uid == (at & AT_EACCESS ? geteuid() : getuid())) {
            if (!(st.st_mode & S_IXUSR))
                return -13;
            mode = (mode & ~X_OK) | R_OK;
        }
    }
#endif
#ifdef __linux__
    if (!path) {
        at |= AT_EMPTY_PATH;
        path = "";
    }
#else
    /* Darwin lacks AT_EMPTY_PATH. For an open directory use the handle
     * directly, otherwise recover and verify the current object name. */
    char name[UK_FILE_MAX_PATH + 1];
    if (!path) {
        struct stat st;
        if (fstat(base, &st))
            return file_error();
        if (S_ISDIR(st.st_mode)) {
            path = ".";
        } else {
            int rc = file_getcwd(base, name);
            if (rc)
                return rc;
            path = name;
        }
    }
#endif
    int dir = base;
    return faccessat(dir, path, (int)mode, at) ? file_error() : 0;
}

int file_open(struct file_queue *q, host_file_t base, struct file_job *job, struct file_object *o)
{
    (void)q;
    const char *path = job->path;
    uint32_t flags = job->flags;
    bool chdir = job->op == UK_HOST_FILE_OP_CHDIR;
    int dir = base;
    int options = O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    options |= flags & UK_FILE_RDWR ? O_RDWR : flags & UK_FILE_WRITE ? O_WRONLY : O_RDONLY;
    if (flags & UK_FILE_CREATE) {
        options |= O_CREAT;
        if (flags & UK_FILE_EXCL)
            options |= O_EXCL;
    }
    if (flags & UK_FILE_TRUNCATE)
        options |= O_TRUNC;
    if (flags & UK_FILE_APPEND)
        options |= O_APPEND;
    if (flags & (UK_FILE_SYNC | UK_FILE_DSYNC))
        options |= O_SYNC;
    if (chdir || (flags & UK_FILE_DIRECTORY))
        options |= O_DIRECTORY;
    options |= O_NOFOLLOW;
    if (!path)
        path = "."; /* fchdir creates an independent directory reference. */
#ifdef __linux__
    if (chdir)
        options = SEARCH_FLAGS | O_NOFOLLOW;
#endif
    /* Reject special files before opening, and recheck the actual fd to
     * handle replacement during lookup. O_NONBLOCK prevents FIFO waits. */
    struct stat st;
    if (!(options & O_EXCL)) {
        if (fstatat(dir, path, &st, AT_SYMLINK_NOFOLLOW)) {
            if (!(options & O_CREAT) || errno != ENOENT)
                return file_error();
        } else if (S_ISLNK(st.st_mode)) {
            return -40;
        } else if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) {
            return -95;
        }
    }
    /* The caller supplied a guest-umasked mode. Host umask and ACLs
     * can further restrict it; never change process-wide credentials. */
    int fd = openat(dir, path, options, (mode_t)job->mode);
    if (fd < 0)
        return file_error();
    int rc = 0;
    if (fstat(fd, &st))
        rc = file_error();
    else if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))
        rc = -95;
    else if (chdir && faccessat(fd, ".", X_OK, AT_EACCESS))
        rc = file_error();
    if (rc) {
        close(fd);
        return rc;
    }
    o->directory = S_ISDIR(st.st_mode);
    o->fd = fd;
    return 0;
}

int file_close(host_file_t fd)
{
    return close(fd) ? file_error() : 0;
}

static int set_attributes(int fd, struct file_job *job)
{
    bool chmod_op = job->op == UK_HOST_FILE_OP_CHMOD;
    mode_t mode = (mode_t)job->mode;
    uid_t uid = (uid_t)job->uid;
    gid_t gid = (gid_t)job->gid;
#ifdef __linux__
    /* CHDIR returns an O_PATH reference. */
    if (job->path || !job->ref || (job->ref->directory && !job->ref->enumerable)) {
        if (!chmod_op)
            return fchownat(fd, "", uid, gid, AT_EMPTY_PATH) ? file_error() : 0;
#ifdef SYS_fchmodat2
        if (!syscall(SYS_fchmodat2, fd, "", mode, AT_EMPTY_PATH))
            return 0;
        if (errno != ENOSYS && errno != EINVAL)
            return file_error();
#endif
        /* Older Linux: chmod the pinned object through procfs. No new
         * open or lookup through the original mutable name. */
        char link[64];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        return chmod(link, mode) ? file_error() : 0;
    }
#endif
    int rc = chmod_op ? fchmod(fd, mode) : fchown(fd, uid, gid);
    return rc ? file_error() : 0;
}

#ifdef __APPLE__
/* Darwin can deny even O_EVTONLY on an owner's mode-000 file. Use
 * native *at permissions in that case, keeping the link policy intact. */
static int setattr_unreadable(int dir, struct file_job *job, bool nofollow)
{
    struct stat st;
    int at = AT_SYMLINK_NOFOLLOW;
    if (fstatat(dir, job->path, &st, at))
        return file_error();
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode))
        return -95;
    if (!nofollow && S_ISLNK(st.st_mode))
        return -40;
    int rc = job->op == UK_HOST_FILE_OP_CHMOD
        ? fchmodat(dir, job->path, (mode_t)job->mode, at)
        : fchownat(dir, job->path, (uid_t)job->uid, (gid_t)job->gid, at);
    return rc ? file_error() : 0;
}
#endif

int file_setattr(struct file_queue *q, host_file_t base, struct file_job *job)
{
    if (!job->path)
        return set_attributes(base, job);
    uint64_t generation;
    int rc = host_reserve(q->ctx, 1, &generation);
    if (rc)
        return rc;
    /* Pin the final object before checking its type. Both kinds of
     * descriptor also support no-follow symlink chown. */
    bool nofollow = (job->flags & UK_FILE_NOFOLLOW) != 0;
#ifdef __linux__
    int options = O_CLOEXEC | O_PATH | O_NOFOLLOW;
#else
    int options = O_CLOEXEC | O_EVTONLY | O_NONBLOCK | O_NOCTTY | (nofollow ? O_SYMLINK : O_NOFOLLOW);
#endif
    int dir = base;
    int fd = openat(dir, job->path, options);
    if (fd < 0) {
        rc = file_error();
#ifdef __APPLE__
        if (rc == -13)
            rc = setattr_unreadable(dir, job, nofollow);
#endif
    } else {
        struct stat st;
        if (fstat(fd, &st))
            rc = file_error();
        else if (S_ISLNK(st.st_mode) && !nofollow)
            rc = -40;
        else if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode))
            rc = -95;
#ifdef __linux__
        else if (S_ISLNK(st.st_mode) && job->op == UK_HOST_FILE_OP_CHMOD)
            rc = -95;
#endif
        else
            rc = set_attributes(fd, job);
        int closed = file_close(fd);
        if (!rc)
            rc = closed;
    }
    host_release(q->ctx, 1);
    return rc;
}

int file_symlink(struct file_queue *q, host_file_t base, struct file_job *job)
{
    (void)q;
    return symlinkat(job->path2, base, job->path) ? file_error() : 0;
}

int file_mkdir(struct file_queue *q, host_file_t base, struct file_job *job)
{
    (void)q;
    int dir = base;
    return mkdirat(dir, job->path, (mode_t)job->mode) ? file_error() : 0;
}

/* Delete and rename act on the directory entry, never the link target.
 * Only the actual rename syscall decides whether a name can be replaced. */
static int entry_type(int dir, const char *name, mode_t *mode)
{
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW))
        return file_error();
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode))
        return -95;
    *mode = st.st_mode;
    return 0;
}

int file_unlink(struct file_queue *q, host_file_t base, struct file_job *job)
{
    (void)q;
    int dir = base;
    mode_t mode;
    int rc = entry_type(dir, job->path, &mode);
    if (rc)
        return rc;
    bool directory = (job->flags & UK_FILE_DIRECTORY) != 0;
    if (directory && !S_ISDIR(mode))
        return -20;
    if (!directory && S_ISDIR(mode))
        return -21;
    return unlinkat(dir, job->path, directory ? AT_REMOVEDIR : 0) ? file_error() : 0;
}

int file_rename(struct file_queue *q, host_file_t base, host_file_t dest, struct file_job *job)
{
    (void)q;
    int from = base;
    int to = dest;
    mode_t mode;
    int rc = entry_type(from, job->path, &mode);
    if (rc)
        return rc;
    rc = entry_type(to, job->path2, &mode);
    if (rc && rc != -2)
        return rc;
    if (!job->flags)
        return renameat(from, job->path, to, job->path2) ? file_error() : 0;
#if defined(__linux__) && defined(SYS_renameat2)
    unsigned flags = job->flags == UK_FILE_NOREPLACE ? RENAME_NOREPLACE : RENAME_EXCHANGE;
    if (!syscall(SYS_renameat2, from, job->path, to, job->path2, flags))
        return 0;
    return errno == ENOSYS ? -95 : file_error();
#elif defined(__APPLE__)
    unsigned flags = job->flags == UK_FILE_NOREPLACE ? RENAME_EXCL : RENAME_SWAP;
    return renameatx_np(from, job->path, to, job->path2, flags) ? file_error() : 0;
#else
    return -95;
#endif
}

/* On success fdopendir assumes ownership of the already charged fd.
 * Keep using the same directory object after a rename. */
int file_dir_next(struct file_queue *q, struct file_object *o,
                  struct uk_file_dirent *entry, char *name)
{
    if (!o->dir_state) {
        o->dir_state = fdopendir(o->fd);
        if (!o->dir_state)
            return file_error();
    }
    DIR *stream = o->dir_state;
    for (;;) {
        errno = 0;
        struct dirent *de = readdir(stream);
        if (!de)
            return errno ? file_error() : 0;
        size_t len = strlen(de->d_name);
        if (len > UK_FILE_MAX_PATH)
            return -36;
        /* d_ino can describe the covered inode at a mount point. Query
         * the same no-follow identity that stat will expose to the guest. */
        struct stat st;
        const char *lookup = de->d_name;
        if (!strcmp(lookup, "..") && !file_same(o->fd, o->root->fd))
            lookup = ".";
        if (fstatat(dirfd(stream), lookup, &st, AT_SYMLINK_NOFOLLOW)) {
            if (errno != ENOENT)
                return file_error();
            if (host_stopping(q->ctx))
                return -108;
            continue; /* Removed since readdir. */
        }
#ifdef __APPLE__
        entry->dev = (uint32_t)st.st_dev;
#else
        entry->dev = st.st_dev;
#endif
        entry->ino_lo = st.st_ino;
        entry->name_len = (uint32_t)len;
        entry->type = (uint32_t)(st.st_mode & S_IFMT) >> 12;
        memcpy(name, de->d_name, len);
        return 1;
    }
}

int file_dir_rewind(struct file_queue *q, struct file_object *o)
{
    (void)q;
    rewinddir(o->dir_state);
    return 0;
}

int file_dir_close(struct file_queue *q, struct file_object *o)
{
    (void)q;
    return closedir(o->dir_state) ? file_error() : 0;
}

int file_read(struct file_queue *q, struct file_job *job, host_file_t fd)
{
    (void)q;
    ssize_t n = pread(fd, job->data, job->capacity, (off_t)job->offset);
    return n < 0 ? file_error() : (int)n;
}

int file_fsync(struct file_queue *q, struct file_object *o, bool data_only)
{
    (void)q;
#ifdef __linux__
    if (data_only)
        return fdatasync(o->fd) ? file_error() : 0;
#else
    (void)data_only;
#endif
    return fsync(o->fd) ? file_error() : 0;
}

static int limit_write(struct file_job *job, host_file_t fd)
{
    if (!(job->flags & UK_FILE_LIMIT))
        return 0;
    off_t pos = (off_t)job->offset;
    if (job->flags & UK_FILE_APPEND) {
        struct stat st;
        if (fstat(fd, &st))
            return file_error();
        pos = st.st_size;
    }
    if (pos < 0)
        return -75;
    if ((uint64_t)pos >= job->limit) {
        job->result.flags |= UK_FILE_LIMIT_EXCEEDED;
        return -27;
    }
    uint64_t left = job->limit - (uint64_t)pos;
    if (left < job->capacity) {
        job->capacity = (uint32_t)left;
    } else if (left > job->capacity && job->input_len > job->capacity &&
               (job->flags & UK_FILE_APPEND)) {
        job->result.flags |= UK_FILE_RETRY_INPUT;
        job->result.end_offset = (uint64_t)pos;
        return -11;
    }
    return 0;
}

/* The worker holds the object's lock across changing O_APPEND, the
 * single native write, and sampling this open description's position.
 * Linux pwrite also appends with O_APPEND set, so clear it explicitly. */
int file_write(struct file_queue *q, struct file_job *job, host_file_t fd)
{
    bool append = (job->flags & UK_FILE_APPEND) != 0;
    int rc = limit_write(job, fd);
    if (rc)
        return rc;
    int old = fcntl(fd, F_GETFL);
    if (old < 0)
        return file_error();
    int wanted = append ? old | O_APPEND : old & ~O_APPEND;
    if (old != wanted && fcntl(fd, F_SETFL, wanted))
        return file_error();
    ssize_t n;
    if ((job->flags & (UK_FILE_SYNC | UK_FILE_DSYNC)) &&
        !(job->ref->flags & (UK_FILE_SYNC | UK_FILE_DSYNC))) {
#if defined(__linux__) && defined(RWF_SYNC) && defined(RWF_DSYNC)
        /* Offset -1 uses and advances the open description's position,
         * including when O_APPEND selects EOF. */
        struct iovec iov = {job->data, job->capacity};
        int sync = job->flags & UK_FILE_SYNC ? RWF_SYNC : RWF_DSYNC;
        n = pwritev2(fd, &iov, 1, append ? (off_t)-1 : (off_t)job->offset, sync);
        if (n < 0 && errno == ENOSYS)
            return -95;
#else
        return -95;
#endif
    } else {
        n = append ? write(fd, job->data, job->capacity)
                   : pwrite(fd, job->data, job->capacity, (off_t)job->offset);
    }
    if (n < 0)
        return file_error();
    if (n && (job->flags & UK_FILE_UPDATE_POS)) {
        file_append_gate(q, job);
        off_t end = lseek(fd, 0, SEEK_CUR);
        if (end < n)
            job->result.flags = UK_FILE_END_UNKNOWN;
        else
            job->result.end_offset = (uint64_t)end;
    }
    return (int)n;
}

static int limit_growth(struct file_job *job, host_file_t fd, uint64_t size)
{
    if (!(job->flags & UK_FILE_LIMIT) || size <= job->limit)
        return 0;
    struct stat st;
    if (fstat(fd, &st))
        return file_error();
    if (st.st_size >= 0 && (uint64_t)st.st_size < size) {
        job->result.flags |= UK_FILE_LIMIT_EXCEEDED;
        return -27;
    }
    return 0;
}

int file_truncate(struct file_queue *q, struct file_job *job,
                  host_file_t base, const char *path, uint64_t size)
{
    if (!path) {
        int rc = limit_growth(job, base, size);
        if (rc)
            return rc;
        return ftruncate(base, (off_t)size) ? file_error() : 0;
    }
    uint64_t generation;
    int rc = host_reserve(q->ctx, 1, &generation);
    if (rc)
        return rc;
    struct file_job open_job = {.op = UK_HOST_FILE_OP_OPEN, .path = path, .flags = UK_FILE_WRITE};
    struct file_object temp = {0};
    rc = file_open(q, base, &open_job, &temp);
    if (!rc) {
        rc = limit_growth(job, temp.fd, size);
        if (!rc && ftruncate(temp.fd, (off_t)size))
            rc = file_error();
        int closed = file_close(temp.fd);
        if (!rc)
            rc = closed;
    }
    host_release(q->ctx, 1);
    return rc;
}

int file_readlink(struct file_queue *q, host_file_t base, const char *path,
                  char *out, uint32_t capacity)
{
    (void)q;
    int dir = base;
    ssize_t n = readlinkat(dir, path, out, capacity);
    return n < 0 ? file_error() : (int)n;
}

int file_stat(struct file_queue *q, host_file_t base, const char *path,
              uint32_t flags, struct uk_file_stat *out, struct file_object *o)
{
    (void)q;
    (void)o;
    int dir = base;
    int at = AT_SYMLINK_NOFOLLOW;
    struct stat st;
    if (path ? fstatat(dir, path, &st, at) : fstat(base, &st))
        return file_error();
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode))
        return -95;
    if (S_ISLNK(st.st_mode) && !(flags & UK_FILE_NOFOLLOW))
        return -40;
    uint64_t nlink = st.st_nlink, blksize = st.st_blksize;
    if (st.st_size < 0 || st.st_blocks < 0 || nlink > UINT32_MAX || blksize > UINT32_MAX)
        return -75;
    out->mask = UK_FILE_STAT_BASIC;
#ifdef __APPLE__
    out->dev = (uint32_t)st.st_dev;
    struct timespec a = st.st_atimespec, m = st.st_mtimespec, c = st.st_ctimespec;
    out->btime = st.st_birthtimespec.tv_sec;
    out->btime_nsec = (uint32_t)st.st_birthtimespec.tv_nsec;
    out->mask |= UK_FILE_STAT_BTIME;
#else
    out->dev = st.st_dev;
    struct timespec a = st.st_atim, m = st.st_mtim, c = st.st_ctim;
#endif
    if ((unsigned long)a.tv_nsec >= 1000000000 || (unsigned long)m.tv_nsec >= 1000000000 ||
        (unsigned long)c.tv_nsec >= 1000000000 || out->btime_nsec >= 1000000000)
        return -75;
    out->ino_lo = st.st_ino;
    out->size = (uint64_t)st.st_size;
    out->blocks = (uint64_t)st.st_blocks;
    out->mode = st.st_mode;
    out->uid = st.st_uid;
    out->gid = st.st_gid;
    out->nlink = (uint32_t)nlink;
    out->blksize = (uint32_t)blksize;
    out->atime = a.tv_sec;
    out->mtime = m.tv_sec;
    out->ctime = c.tv_sec;
    out->atime_nsec = (uint32_t)a.tv_nsec;
    out->mtime_nsec = (uint32_t)m.tv_nsec;
    out->ctime_nsec = (uint32_t)c.tv_nsec;
    return 0;
}
