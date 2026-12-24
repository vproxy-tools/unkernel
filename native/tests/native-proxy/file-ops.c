/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/close_range.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef __aarch64__
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "file-ops.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static int guest;
static const char data[] = "abX123GHIJ";

static void expect(int fd, const char *text)
{
    char buf[32];
    size_t n = strlen(text);
    CHECK(n <= sizeof(buf));
    CHECK(pread(fd, buf, n, 0) == (ssize_t)n && !memcmp(buf, text, n));
}

static int create(int dir, const char *name)
{
    struct open_how how = {.flags = O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, .mode = 0600};
    int fd = syscall(SYS_openat2, dir, name, &how, sizeof(how));
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    return fd;
}

static void resolution(int local, int rw)
{
    struct {
        struct open_how how;
        unsigned long extra;
    } h = {{.flags = O_CREAT | O_EXCL | O_RDWR, .mode = 0600}, 1};
    FAILS(syscall(SYS_openat2, local, "bad", &h, 8), EINVAL);
    FAILS(syscall(SYS_openat2, local, "bad", &h, sizeof(h)), E2BIG);
    h.how.flags = O_RDONLY;
    FAILS(syscall(SYS_openat2, local, "data", &h, sizeof(h.how)), EINVAL);
    FAILS(faccessat(local, "bad", F_OK, 0), ENOENT);
    h.how.mode = 0;
    h.how.resolve = RESOLVE_BENEATH;
    FAILS(syscall(SYS_openat2, local, "../rw/data", &h, sizeof(h.how)), EXDEV);
    if (guest)
        FAILS(syscall(SYS_openat2, rw, "data", &h, sizeof(h.how)), EOPNOTSUPP);
    h.how.resolve = RESOLVE_NO_SYMLINKS;
    CHECK(!symlinkat("data", local, "link"));
    FAILS(syscall(SYS_openat2, local, "link", &h, sizeof(h.how)), ELOOP);
    h.how.resolve = RESOLVE_NO_XDEV;
    if (guest)
        FAILS(syscall(SYS_openat2, local, "../rw/data", &h, sizeof(h.how)), EXDEV);
    h.extra = 0;
    int fd = syscall(SYS_openat2, local, "data", &h, sizeof(h));
    CHECK(fd >= 0 && !close(fd));
}

/* Use the kernel ABI directly so libc cannot fall back to readv/writev
 * when the proxy misses a v2 syscall. Both tested ABIs use 64-bit longs. */
static void vectors(int fd)
{
    struct iovec start[] = {{"ab", 2}, {NULL, 0}, {"cdef", 4}};
    CHECK(syscall(SYS_pwritev, fd, start, 3, 0L, 0) == 6);
    CHECK(lseek(fd, 0, SEEK_CUR) == 0);
    char buf[8] = {0};
    struct iovec parts[] = {{buf, 1}, {buf + 4, 2}};
    CHECK(syscall(SYS_preadv, fd, parts, 2, 1L, 0) == 3);
    CHECK(buf[0] == 'b' && !memcmp(buf + 4, "cd", 2));
    CHECK(syscall(SYS_preadv, fd, parts, 2, 5L, 0) == 1 && buf[0] == 'f');
    CHECK(syscall(SYS_preadv, fd, parts, 2, (1L << 32) + 1, 0) == 0);
    struct iovec replace[] = {{"XY", 2}, {"Z", 1}};
    CHECK(syscall(SYS_pwritev2, fd, replace, 2, 2L, 0, 0) == 3);
    CHECK(syscall(SYS_preadv2, fd, parts, 2, 3L, 0, 0) == 3);
    CHECK(buf[0] == 'Y' && !memcmp(buf + 4, "Zf", 2));
    CHECK(lseek(fd, 0, SEEK_CUR) == 0);
    CHECK(syscall(SYS_preadv2, fd, parts, 2, -1L, 0, 0) == 3);
    CHECK(buf[0] == 'a' && !memcmp(buf + 4, "bX", 2));
    CHECK(lseek(fd, 0, SEEK_CUR) == 3);
    struct iovec sequential[] = {{"1", 1}, {"23", 2}};
    CHECK(syscall(SYS_pwritev2, fd, sequential, 2, -1L, 0, 0) == 3);
    CHECK(lseek(fd, 0, SEEK_CUR) == 6);
    CHECK(lseek(fd, 2, SEEK_SET) == 2);
    struct iovec append[] = {{"G", 1}, {"H", 1}, {"I", 1}, {"J", 1}};
    CHECK(syscall(SYS_pwritev2, fd, append, 2, 0L, 0, RWF_APPEND) == 2);
    CHECK(lseek(fd, 0, SEEK_CUR) == 2);
    CHECK(syscall(SYS_pwritev2, fd, append + 2, 2, -1L, 0, RWF_APPEND) == 2);
    FAILS(syscall(SYS_preadv, fd, parts, 1025, 0L, 0), EINVAL);
    FAILS(syscall(SYS_pwritev2, fd, replace, 2, -2L, 0, 0), EINVAL);
    FAILS(syscall(SYS_preadv2, fd, (void *)-1, 2, 0L, 0, 0), EFAULT);
    CHECK(lseek(fd, 0, SEEK_CUR) == 10);
    expect(fd, data);
}

static void local_copy(int dir, int src)
{
    int dst = create(dir, "partial");
    off_t in = 2, out = 0;
    FAILS(syscall(SYS_copy_file_range, src, &in, dst, &out, 4, 1), EINVAL);
    CHECK(in == 2 && out == 0);
    CHECK(syscall(SYS_copy_file_range, src, &in, dst, &out, 4, 0) == 4);
    CHECK(in == 6 && out == 4);
    CHECK(lseek(src, 0, SEEK_CUR) == 10 && lseek(dst, 0, SEEK_CUR) == 0);
    CHECK(lseek(src, 6, SEEK_SET) == 6 && lseek(dst, 4, SEEK_SET) == 4);
    CHECK(syscall(SYS_copy_file_range, src, NULL, dst, NULL, 8, 0) == 4);
    CHECK(lseek(src, 0, SEEK_CUR) == 10 && lseek(dst, 0, SEEK_CUR) == 8);
    expect(dst, "X123GHIJ");
    CHECK(!close(dst));
}

static void copy_pair(int src, int dir, const char *name, int error)
{
    int dst = create(dir, name);
    CHECK(lseek(src, 0, SEEK_SET) == 0);
    if (guest) {
        off_t in = 1, out = 2;
        FAILS(syscall(SYS_copy_file_range, src, &in, dst, &out, 4, 0), error);
        CHECK(in == 1 && out == 2);
        FAILS(syscall(SYS_copy_file_range, src, NULL, dst, NULL, 10, 0), error);
        CHECK(lseek(src, 0, SEEK_CUR) == 0 && lseek(dst, 0, SEEK_CUR) == 0);
        char buf[10];
        CHECK(pread(dst, buf, 1, 0) == 0);
        /* Fall back on the very same descriptors after the rejected copy. */
        CHECK(read(src, buf, 10) == 10 && write(dst, buf, 10) == 10);
    } else {
        CHECK(syscall(SYS_copy_file_range, src, NULL, dst, NULL, 10, 0) == 10);
    }
    CHECK(lseek(src, 0, SEEK_CUR) == 10 && lseek(dst, 0, SEEK_CUR) == 10);
    expect(dst, data);
    CHECK(!close(dst));
}

static void ranges(int local, int rw)
{
    int low = openat(local, "data", O_RDONLY);
    int first = dup(low);
    int hole = dup(low);
    int host = open(LIBM, O_RDONLY);
    int last = openat(rw, "data", O_RDONLY);
    int high = dup(last);
    CHECK(low >= 0 && low < first && first < hole && hole < host && host < last && last < high);
    CHECK(!close(hole));
    FAILS(syscall(SYS_close_range, last, first, 0), EINVAL);
    FAILS(syscall(SYS_close_range, first, last, 1U << 30), EINVAL);
    CHECK(!fcntl(first, F_GETFD) && !fcntl(host, F_GETFD) && !fcntl(last, F_GETFD));
    CHECK(!syscall(SYS_close_range, first, last, CLOSE_RANGE_CLOEXEC));
    CHECK(fcntl(first, F_GETFD) == FD_CLOEXEC && fcntl(host, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(last, F_GETFD) == FD_CLOEXEC);
    CHECK(!fcntl(low, F_GETFD) && !fcntl(high, F_GETFD));
    FAILS(fcntl(hole, F_GETFD), EBADF);
    expect(first, data);
    expect(host, "\177ELF");
    expect(last, data);
    CHECK(!syscall(SYS_close_range, first, last, 0));
    CHECK(!syscall(SYS_close_range, first, last, 0));
    FAILS(fcntl(first, F_GETFD), EBADF);
    FAILS(fcntl(host, F_GETFD), EBADF);
    FAILS(fcntl(last, F_GETFD), EBADF);
    expect(low, data);
    expect(high, data);

    /* Swap the roles of the retired numbers before closing up to UINT_MAX. */
    CHECK(open(LIBM, O_RDONLY) == first);
    CHECK(dup2(low, hole) == hole);
    CHECK(dup2(high, host) == host);
    /* An inherited descriptor inside the range may also have been freed. */
    int extra = open(LIBM, O_RDONLY);
    CHECK(extra > first && extra <= last);
    CHECK(!fcntl(first, F_GETFD) && !fcntl(host, F_GETFD) && !fcntl(extra, F_GETFD));
    expect(first, "\177ELF");
    expect(host, data);
    expect(extra, "\177ELF");
    CHECK(!syscall(SYS_close_range, first, UINT_MAX, CLOSE_RANGE_CLOEXEC));
    CHECK(fcntl(high, F_GETFD) == FD_CLOEXEC && !fcntl(low, F_GETFD));
    CHECK(!syscall(SYS_close_range, first, UINT_MAX, 0));
    FAILS(close(first), EBADF);
    FAILS(close(host), EBADF);
    FAILS(close(extra), EBADF);
    FAILS(close(high), EBADF);
    expect(low, data);
    CHECK(!close(low));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && (!strcmp(argv[1], "direct") || !strcmp(argv[1], "guest")));
    guest = !strcmp(argv[1], "guest");
    int local = open("local", O_RDONLY | O_DIRECTORY);
    int rw = open("rw", O_RDONLY | O_DIRECTORY);
    CHECK(local >= 0 && rw >= 0);
    int l = create(local, "data"), r = create(rw, "data");
    vectors(l);
    vectors(r);
    resolution(local, rw);
    local_copy(local, l);
    copy_pair(l, rw, "from-local", EXDEV);
    copy_pair(r, local, "from-rw", EXDEV);
    copy_pair(r, rw, "from-rw", EOPNOTSUPP);
    CHECK(!close(l) && !close(r));
    ranges(local, rw);
    CHECK(!close(local) && !close(rw));
    CHECK(puts("PASS-FILE-OPS") >= 0);
    return 0;
}
