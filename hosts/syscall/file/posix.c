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
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/xattr.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif
#elif defined(__APPLE__)
#include <sys/mount.h>
#include <sys/xattr.h>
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

#define ROOTLESS_CRED_MAGIC 0x554B4352U /* "UKCR" */
#define ROOTLESS_XATTR_NAME "user.unkernel.cred"

struct rootless_cred {
    uint32_t magic;
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;
};

static unsigned rootless_bucket(uint64_t dev, uint64_t ino)
{
    uint64_t h = dev ^ (ino * 11400714819323198485ULL);
    return (unsigned)((h ^ (h >> 32)) % ROOTLESS_CRED_BUCKETS);
}

static bool rootless_mem_get(struct file_export *exp, uint64_t dev, uint64_t ino,
                             struct rootless_cred *out)
{
    unsigned b = rootless_bucket(dev, ino);
    host_lock(&exp->cred_lock);
    for (struct rootless_cred_entry *e = exp->cred_buckets[b]; e; e = e->next) {
        if (e->dev == dev && e->ino == ino) {
            out->magic = ROOTLESS_CRED_MAGIC;
            out->uid = e->uid;
            out->gid = e->gid;
            out->mode = e->mode;
            host_unlock(&exp->cred_lock);
            return true;
        }
    }
    host_unlock(&exp->cred_lock);
    return false;
}

static int rootless_mem_put(struct file_export *exp, uint64_t dev, uint64_t ino,
                            const struct rootless_cred *in)
{
    unsigned b = rootless_bucket(dev, ino);
    host_lock(&exp->cred_lock);
    for (struct rootless_cred_entry *e = exp->cred_buckets[b]; e; e = e->next) {
        if (e->dev == dev && e->ino == ino) {
            e->uid = in->uid;
            e->gid = in->gid;
            e->mode = in->mode;
            host_unlock(&exp->cred_lock);
            return 0;
        }
    }
    struct rootless_cred_entry *e = malloc(sizeof(*e));
    if (!e) {
        host_unlock(&exp->cred_lock);
        return -12;
    }
    e->dev = dev;
    e->ino = ino;
    e->uid = in->uid;
    e->gid = in->gid;
    e->mode = in->mode;
    e->next = exp->cred_buckets[b];
    exp->cred_buckets[b] = e;
    host_unlock(&exp->cred_lock);
    return 0;
}

static void rootless_mem_del(struct file_export *exp, uint64_t dev, uint64_t ino)
{
    unsigned b = rootless_bucket(dev, ino);
    host_lock(&exp->cred_lock);
    struct rootless_cred_entry **pp = &exp->cred_buckets[b];
    while (*pp) {
        struct rootless_cred_entry *e = *pp;
        if (e->dev == dev && e->ino == ino) {
            *pp = e->next;
            free(e);
            break;
        }
        pp = &e->next;
    }
    host_unlock(&exp->cred_lock);
}

static int rootless_chmod_fd(int fd, mode_t mode)
{
#ifdef __linux__
#ifdef SYS_fchmodat2
    if (!syscall(SYS_fchmodat2, fd, "", mode, AT_EMPTY_PATH))
        return 0;
    if (errno != ENOSYS && errno != EINVAL)
        return -errno;
#endif
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    return chmod(link, mode) ? -errno : 0;
#else
    return fchmod(fd, mode) ? -errno : 0;
#endif
}

static int rootless_xattr_get_fd(int fd, struct rootless_cred *out)
{
    ssize_t n;
#ifdef __linux__
    n = fgetxattr(fd, ROOTLESS_XATTR_NAME, out, sizeof(*out));
    if (n < 0 && errno == EBADF) {
        char link[64];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        n = getxattr(link, ROOTLESS_XATTR_NAME, out, sizeof(*out));
    }
#elif defined(__APPLE__)
    n = fgetxattr(fd, ROOTLESS_XATTR_NAME, out, sizeof(*out), 0, 0);
#else
    (void)fd;
    (void)out;
    errno = ENOTSUP;
    n = -1;
#endif
    if (n == (ssize_t)sizeof(*out) && out->magic == ROOTLESS_CRED_MAGIC)
        return 1;
    if (n < 0 && (errno == EOPNOTSUPP || errno == ENOTSUP))
        return -1;
    return 0;
}

static int rootless_xattr_set_fd(int fd, const struct rootless_cred *in)
{
    int rc;
#ifdef __linux__
    rc = fsetxattr(fd, ROOTLESS_XATTR_NAME, in, sizeof(*in), 0);
    if (rc < 0 && errno == EBADF) {
        char link[64];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        rc = setxattr(link, ROOTLESS_XATTR_NAME, in, sizeof(*in), 0);
    }
#elif defined(__APPLE__)
    rc = fsetxattr(fd, ROOTLESS_XATTR_NAME, in, sizeof(*in), 0, 0);
#else
    (void)fd;
    (void)in;
    errno = ENOTSUP;
    rc = -1;
#endif
    return rc < 0 ? -errno : 0;
}

static bool rootless_load_cred(struct file_export *exp, int fd, int dir,
                               const char *path, const struct stat *st,
                               struct rootless_cred *out)
{
    if (rootless_mem_get(exp, (uint64_t)st->st_dev, (uint64_t)st->st_ino, out))
        return true;
    if (S_ISLNK(st->st_mode) || __atomic_load_n(&exp->xattr_unsupported, __ATOMIC_RELAXED))
        return false;
    int r = 0;
    if (fd >= 0) {
        r = rootless_xattr_get_fd(fd, out);
    } else if (path) {
#ifdef __linux__
        int xfd = openat(dir, path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
#else
        int xfd = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
#endif
        if (xfd >= 0) {
            r = rootless_xattr_get_fd(xfd, out);
            close(xfd);
        }
    }
    if (r < 0) {
        __atomic_store_n(&exp->xattr_unsupported, true, __ATOMIC_RELAXED);
        return false;
    }
    return r > 0;
}

static int rootless_save_cred(struct file_export *exp, int fd, const struct stat *st,
                              const struct rootless_cred *cred)
{
    if (!S_ISLNK(st->st_mode) && !__atomic_load_n(&exp->xattr_unsupported, __ATOMIC_RELAXED)) {
        int rc = rootless_xattr_set_fd(fd, cred);
        if (rc == -EACCES) {
            mode_t hmode = (st->st_mode & 0777U) | S_IRUSR | S_IWUSR |
                           (S_ISDIR(st->st_mode) ? S_IXUSR : 0U);
            if (!rootless_chmod_fd(fd, hmode))
                rc = rootless_xattr_set_fd(fd, cred);
        }
        if (rc == 0) {
            rootless_mem_del(exp, (uint64_t)st->st_dev, (uint64_t)st->st_ino);
            return 0;
        }
        if (rc == -EOPNOTSUPP || rc == -ENOTSUP)
            __atomic_store_n(&exp->xattr_unsupported, true, __ATOMIC_RELAXED);
    }
    return rootless_mem_put(exp, (uint64_t)st->st_dev, (uint64_t)st->st_ino, cred);
}

static mode_t rootless_safe_host_mode(mode_t mode, bool is_dir)
{
    return (mode & 0777U) | S_IRUSR | S_IWUSR | (is_dir ? S_IXUSR : 0U);
}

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
    struct stat held;
    if (fstat(fd, &held))
        return file_error();
    if (!held.st_nlink)
        return -2;
#ifndef __linux__
    struct stat named;
    if (stat(path, &named))
        return file_error();
    if (held.st_dev != named.st_dev || held.st_ino != named.st_ino)
        return -2;
#endif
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

static bool ipc_entry(mode_t mode)
{
#ifdef __linux__
    return S_ISSOCK(mode) || S_ISFIFO(mode);
#else
    (void)mode;
    return false;
#endif
}

#ifdef __linux__
void file_ipc_mode(struct file_export *exp, int base, const char *leaf, uk_syscall_req_t *req)
{
    int fd = openat(base, leaf, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return;
    struct stat st;
    if (!fstat(fd, &st) && ipc_entry(st.st_mode)) {
        mode_t mode = req->args.file.mode & 0777;
        if (exp->rootless_map) {
            /* user.* xattrs are unavailable on special files. */
            rootless_mem_put(exp, st.st_dev, st.st_ino, &(struct rootless_cred){
                .magic = ROOTLESS_CRED_MAGIC, .uid = req->args.file.uid,
                .gid = req->args.file.gid, .mode = mode
            });
            mode = rootless_safe_host_mode(mode, false);
        }
        rootless_chmod_fd(fd, mode);
    }
    close(fd);
}
#endif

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
    bool creating_new = (options & O_EXCL) != 0;
    if (!(options & O_EXCL)) {
        if (fstatat(dir, path, &st, AT_SYMLINK_NOFOLLOW)) {
            if (!(options & O_CREAT) || errno != ENOENT)
                return file_error();
            creating_new = true;
        } else if (S_ISLNK(st.st_mode)) {
            return -40;
        } else if (ipc_entry(st.st_mode) && S_ISSOCK(st.st_mode)) {
            return -EOPNOTSUPP;
        } else if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !ipc_entry(st.st_mode)) {
            return -95;
        }
    }
    /* The caller supplied a guest-umasked mode. Host umask and ACLs
     * can further restrict it; never change process-wide credentials. */
    bool rootless = job->root && job->root->rootless_map;
    mode_t create_mode = (mode_t)job->mode;
    if (rootless && (options & O_CREAT))
        create_mode = rootless_safe_host_mode(create_mode, false);
    int fd = openat(dir, path, options, create_mode);
    if (fd < 0)
        return file_error();
    int rc = 0;
    if (fstat(fd, &st))
        rc = file_error();
    else if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode) &&
             !(ipc_entry(st.st_mode) && S_ISFIFO(st.st_mode)))
        rc = -95;
    else if (chdir && faccessat(fd, ".", X_OK, AT_EACCESS))
        rc = file_error();
    if (rc) {
        close(fd);
        return rc;
    }
    if (rootless && creating_new && (options & O_CREAT)) {
        uint32_t vmode = job->mode & 07777U;
        if (job->uid != 0 || job->gid != 0 || vmode != (uint32_t)(st.st_mode & 07777U)) {
            struct rootless_cred cred = {
                .magic = ROOTLESS_CRED_MAGIC,
                .uid = job->uid,
                .gid = job->gid,
                .mode = vmode,
            };
            (void)rootless_save_cred(job->root, fd, &st, &cred);
        }
    }
    o->fifo = S_ISFIFO(st.st_mode);
    o->directory = S_ISDIR(st.st_mode);
    o->fd = fd;
    return 0;
}

int file_close(host_file_t fd)
{
    return close(fd) ? file_error() : 0;
}

static int set_attributes_rootless(struct file_export *exp, int fd, struct file_job *job)
{
    struct stat st;
    if (fstat(fd, &st))
        return file_error();
    struct rootless_cred cred;
    if (!rootless_load_cred(exp, fd, -1, NULL, &st, &cred)) {
        cred.magic = ROOTLESS_CRED_MAGIC;
        cred.uid = st.st_uid == geteuid() ? 0U : (uint32_t)st.st_uid;
        cred.gid = st.st_gid == getegid() ? 0U : (uint32_t)st.st_gid;
        cred.mode = (uint32_t)(st.st_mode & 07777U);
    }
    if (job->op == UK_HOST_FILE_OP_CHOWN) {
        if (job->uid != UINT32_MAX)
            cred.uid = job->uid;
        if (job->gid != UINT32_MAX)
            cred.gid = job->gid;
        return rootless_save_cred(exp, fd, &st, &cred);
    }
    /* CHMOD: preserve full 12-bit virtual mode (incl. SUID/SGID/sticky) while
     * keeping host owner read/write (and dir exec) so rootless host ops stay
     * accessible and xattrs remain readable/writable. */
    cred.mode = job->mode & 07777U;
    if (!S_ISLNK(st.st_mode)) {
        mode_t hmode = rootless_safe_host_mode((mode_t)cred.mode, S_ISDIR(st.st_mode));
        int rc = rootless_chmod_fd(fd, hmode);
        if (rc) {
            errno = -rc;
            return file_error();
        }
    }
    return rootless_save_cred(exp, fd, &st, &cred);
}

static int set_attributes(int fd, struct file_job *job)
{
    if (job->root && job->root->rootless_map)
        return set_attributes_rootless(job->root, fd, job);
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
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode) && !ipc_entry(st.st_mode))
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
        else if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode) && !ipc_entry(st.st_mode))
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
    bool rootless = job->root && job->root->rootless_map;
    mode_t hmode = rootless ? rootless_safe_host_mode((mode_t)job->mode, true)
                            : (mode_t)job->mode;
    if (mkdirat(dir, job->path, hmode))
        return file_error();
    if (rootless) {
        uint32_t vmode = job->mode & 07777U;
        int xfd = openat(dir, job->path, SEARCH_FLAGS | O_NOFOLLOW);
        if (xfd >= 0) {
            struct stat st;
            if (!fstat(xfd, &st) &&
                (job->uid != 0 || job->gid != 0 || vmode != (uint32_t)(st.st_mode & 07777U))) {
                struct rootless_cred cred = {
                    .magic = ROOTLESS_CRED_MAGIC,
                    .uid = job->uid,
                    .gid = job->gid,
                    .mode = vmode,
                };
                (void)rootless_save_cred(job->root, xfd, &st, &cred);
            }
            close(xfd);
        }
    }
    return 0;
}

/* Delete and rename act on the directory entry, never the link target.
 * Only the actual rename syscall decides whether a name can be replaced. */
static int entry_type(int dir, const char *name, mode_t *mode)
{
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW))
        return file_error();
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode) && !ipc_entry(st.st_mode))
        return -95;
    *mode = st.st_mode;
    return 0;
}

int file_unlink(struct file_queue *q, host_file_t base, struct file_job *job)
{
    (void)q;
    int dir = base;
    struct stat st;
    if (fstatat(dir, job->path, &st, AT_SYMLINK_NOFOLLOW))
        return file_error();
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode) && !ipc_entry(st.st_mode))
        return -95;
    bool directory = (job->flags & UK_FILE_DIRECTORY) != 0;
    if (directory && !S_ISDIR(st.st_mode))
        return -20;
    if (!directory && S_ISDIR(st.st_mode))
        return -21;
    if (unlinkat(dir, job->path, directory ? AT_REMOVEDIR : 0))
        return file_error();
    if (job->root && job->root->rootless_map)
        rootless_mem_del(job->root, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
    return 0;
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

int file_link(struct file_queue *q, host_file_t base, host_file_t dest, struct file_job *job)
{
    (void)q;
    mode_t mode;
    int rc = entry_type(base, job->path, &mode);
    if (rc)
        return rc;
    if (S_ISDIR(mode))
        return -1; /* EPERM */
    return linkat(base, job->path, dest, job->path2, 0) ? file_error() : 0;
}

int file_statfs(struct file_queue *q, host_file_t base, struct uk_file_statfs *out)
{
    (void)q;
    struct statfs sf;
    if (fstatfs(base, &sf))
        return file_error();
    out->type = (uint64_t)sf.f_type;
    out->bsize = (uint64_t)sf.f_bsize;
    out->blocks = (uint64_t)sf.f_blocks;
    out->bfree = (uint64_t)sf.f_bfree;
    out->bavail = (uint64_t)sf.f_bavail;
    out->files = (uint64_t)sf.f_files;
    out->ffree = (uint64_t)sf.f_ffree;
#ifdef __linux__
    out->namelen = (uint64_t)sf.f_namelen;
    out->frsize = (uint64_t)sf.f_frsize;
    out->flags = (uint64_t)sf.f_flags;
#else
    out->namelen = 255;
    out->frsize = (uint64_t)sf.f_bsize;
    out->flags = (uint64_t)sf.f_flags;
#endif
    return 0;
}

static void decode_utime(int64_t sec, int64_t nsec, struct timespec *out)
{
    out->tv_sec = (time_t)sec;
    if (nsec == (int64_t)UK_FILE_UTIME_NOW)
        out->tv_nsec = UTIME_NOW;
    else if (nsec == (int64_t)UK_FILE_UTIME_OMIT)
        out->tv_nsec = UTIME_OMIT;
    else
        out->tv_nsec = (long)nsec;
}

int file_utimens(struct file_queue *q, host_file_t base, struct file_job *job)
{
    (void)q;
    struct timespec ts[2];
    decode_utime(job->utimens.atime_sec, job->utimens.atime_nsec, &ts[0]);
    decode_utime(job->utimens.mtime_sec, job->utimens.mtime_nsec, &ts[1]);
    if (!job->path) {
#ifdef __linux__
        if (job->ref && job->ref->directory && !job->ref->enumerable) {
            char link[64];
            snprintf(link, sizeof(link), "/proc/self/fd/%d", base);
            return utimensat(AT_FDCWD, link, ts, 0) ? file_error() : 0;
        }
#endif
        return futimens(base, ts) ? file_error() : 0;
    }
    int at = (job->flags & UK_FILE_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0;
    mode_t mode;
    int rc = entry_type(base, job->path, &mode);
    if (rc)
        return rc;
    if (S_ISLNK(mode) && !(job->flags & UK_FILE_NOFOLLOW))
        return -40;
    return utimensat(base, job->path, ts, at) ? file_error() : 0;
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

#ifdef __linux__
int file_fallocate(struct file_job *job, host_file_t fd)
{
    int mode = 0;
    if (job->flags & UK_FILE_PUNCH_HOLE) {
        mode = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
    } else {
        int rc = limit_growth(job, fd, job->offset + job->input_len);
        if (rc)
            return rc;
    }
    return fallocate(fd, mode, (off_t)job->offset, (off_t)job->input_len) ? file_error() : 0;
}
#endif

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

int file_stat(struct file_queue *q, struct file_export *exp, host_file_t base,
              const char *path, uint32_t flags, struct uk_file_stat *out,
              struct file_object *o)
{
    (void)q;
    (void)o;
    int dir = base;
    int at = AT_SYMLINK_NOFOLLOW;
    struct stat st;
    if (path ? fstatat(dir, path, &st, at) : fstat(base, &st))
        return file_error();
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode) && !ipc_entry(st.st_mode))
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
    if (exp && exp->rootless_map) {
        struct rootless_cred cred;
        if (rootless_load_cred(exp, path ? -1 : base, dir, path, &st, &cred)) {
            out->uid = cred.uid;
            out->gid = cred.gid;
            out->mode = (out->mode & ~07777U) | (cred.mode & 07777U);
        } else {
            if (out->uid == (uint32_t)geteuid())
                out->uid = 0;
            if (out->gid == (uint32_t)getegid())
                out->gid = 0;
        }
    }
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
