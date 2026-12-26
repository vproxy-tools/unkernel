/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fuse.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "fuse-fault.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static volatile sig_atomic_t stopped;

static void stop_server(int signal)
{
    (void)signal;
    stopped = 1;
}

static void fill_attr(struct fuse_attr *attr, uint64_t ino)
{
    attr->ino = ino;
    attr->mode = ino == FUSE_ROOT_ID ? S_IFDIR | 0500 : S_IFREG | 0600;
    attr->nlink = 1;
    attr->uid = geteuid();
    attr->gid = getegid();
    attr->blksize = 512;
    if (ino != FUSE_ROOT_ID) {
        attr->size = 512;
        attr->blocks = 1;
    }
}

static void reply(int fd, uint64_t unique, int error, const void *data, size_t len)
{
    struct fuse_out_header out = {
        .len = sizeof(out) + len,
        .error = error,
        .unique = unique,
    };
    struct iovec parts[] = {{&out, sizeof(out)}, {(void *)data, len}};
    CHECK(writev(fd, parts, 2) == (ssize_t)(sizeof(out) + len));
}

static void serve(int fd, int *seen, const sigset_t *wait_mask)
{
    for (;;) {
        if (stopped)
            break;
        struct pollfd input = {.fd = fd, .events = POLLIN};
        int ready = ppoll(&input, 1, NULL, wait_mask);
        if (ready < 0 && errno == EINTR)
            continue;
        CHECK(ready >= 0);
        if (stopped)
            break;
        char request[8192];
        ssize_t len = read(fd, request, sizeof(request));
        if (len < 0 && (errno == EINTR || errno == ENODEV)) {
            if (stopped || errno == ENODEV)
                break;
            continue;
        }
        CHECK(len >= (ssize_t)sizeof(struct fuse_in_header));
        struct fuse_in_header *in = (void *)request;
        switch (in->opcode) {
        case FUSE_INIT: {
            struct fuse_init_in *init = (void *)(in + 1);
            struct fuse_init_out out = {
                .major = FUSE_KERNEL_VERSION,
                .minor = init->minor,
                .max_readahead = init->max_readahead,
                .max_background = 16,
                .congestion_threshold = 12,
                .max_write = 4096,
                .time_gran = 1,
                .max_pages = 1,
            };
            reply(fd, in->unique, 0, &out, sizeof(out));
            break;
        }
        case FUSE_LOOKUP: {
            struct fuse_entry_out out = {.nodeid = 2, .generation = 1};
            fill_attr(&out.attr, 2);
            reply(fd, in->unique, 0, &out, sizeof(out));
            break;
        }
        case FUSE_GETATTR: {
            struct fuse_attr_out out = {};
            fill_attr(&out.attr, in->nodeid);
            reply(fd, in->unique, 0, &out, sizeof(out));
            break;
        }
        case FUSE_OPEN: {
            struct fuse_open_out out = {.fh = 2, .open_flags = FOPEN_DIRECT_IO};
            reply(fd, in->unique, 0, &out, sizeof(out));
            break;
        }
        case FUSE_FLUSH:
        case FUSE_RELEASE:
            reply(fd, in->unique, 0, NULL, 0);
            break;
        case FUSE_FORGET:
            break;
        case FUSE_READ:
            seen[0]++;
            reply(fd, in->unique, -EIO, NULL, 0);
            break;
        case FUSE_WRITE:
            seen[1]++;
            reply(fd, in->unique, -EIO, NULL, 0);
            break;
        default:
            reply(fd, in->unique, -ENOSYS, NULL, 0);
            break;
        }
    }
}

static void write_text(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0);
    size_t len = strlen(text);
    CHECK(write(fd, text, len) == (ssize_t)len);
    CHECK(!close(fd));
}

static int server(const char *dir, const char *ready, const char *counts)
{
    int seen[2] = {};
    CHECK(!mkdir(dir, 0700));
    int fd = open("/dev/fuse", O_RDWR);
    CHECK(fd >= 0);
    char options[256];
    CHECK(snprintf(options, sizeof(options),
                   "fd=%d,rootmode=40000,user_id=%u,group_id=%u",
                   fd, geteuid(), getegid()) > 0);
    CHECK(!mount("fuse", dir, "fuse", MS_NODEV | MS_NOSUID, options));
    struct sigaction sa = {.sa_handler = stop_server};
    CHECK(!sigemptyset(&sa.sa_mask) && !sigaction(SIGTERM, &sa, NULL));
    sigset_t block, wait_mask;
    CHECK(!sigemptyset(&block) && !sigaddset(&block, SIGTERM));
    CHECK(!sigprocmask(SIG_BLOCK, &block, &wait_mask));
    write_text(ready, "ready\n");
    serve(fd, seen, &wait_mask);
    CHECK(!sigprocmask(SIG_SETMASK, &wait_mask, NULL));
    CHECK(!close(fd));

    char text[64];
    CHECK(snprintf(text, sizeof(text), "%d %d\n", seen[0], seen[1]) > 0);
    write_text(counts, text);
    CHECK(!umount(dir) && !rmdir(dir));
    return 0;
}

static int client(const char *dir)
{
    char path[PATH_MAX];
    CHECK(snprintf(path, sizeof(path), "%s/file", dir) > 0);
    int fd = open(path, O_RDWR | O_DIRECT);
    CHECK(fd >= 0);
    FAILS(read(fd, (void *)4096, 512), EFAULT);
    CHECK(lseek(fd, 0, SEEK_CUR) == 0);
    FAILS(write(fd, (void *)4096, 512), EFAULT);
    CHECK(lseek(fd, 0, SEEK_CUR) == 0);
    CHECK(!close(fd));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 5 && !strcmp(argv[1], "server"))
        return server(argv[2], argv[3], argv[4]);
    if (argc == 3 && !strcmp(argv[1], "client"))
        return client(argv[2]);
    CHECK(!"usage: fuse-fault server DIR READY COUNTS | client DIR");
}
