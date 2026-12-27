/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* One dynamic application uses both Guest files and pinned runtime files. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef __aarch64__
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#endif

static int errors = 2, library;

static void fail(int line, const char *expr)
{
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "files.c:%d: %s (errno %d)\n", line, expr, errno);
    if (n > 0 && (size_t)n < sizeof(buf) && write(errors, buf, n) != n)
        _Exit(91);
    _Exit(90);
}

#define CHECK(expr) do { if (!(expr)) fail(__LINE__, #expr); } while (0)

static void expect(int fd, const char *text)
{
    char buf[32];
    size_t n = strlen(text);
    CHECK(n <= sizeof(buf));
    CHECK(read(fd, buf, n) == (ssize_t)n && !memcmp(buf, text, n));
}

static void check_library(void)
{
    char buf[4];
    CHECK(pread(library, buf, 4, 0) == 4 && !memcmp(buf, "\177ELF", 4));
}

static void directory(int dir)
{
    int found = 0;
    for (;;) {
        _Alignas(struct dirent64) char buf[4096];
        long n = syscall(SYS_getdents64, dir, buf, sizeof(buf));
        CHECK(n >= 0 && (size_t)n <= sizeof(buf));
        if (!n)
            break;
        for (long pos = 0; pos < n;) {
            struct dirent64 *e = (void *)(buf + pos);
            size_t header = offsetof(struct dirent64, d_name);
            CHECK((size_t)(n - pos) > header && e->d_reclen > header);
            CHECK(e->d_reclen <= n - pos && !(e->d_reclen % 8));
            CHECK(memchr(e->d_name, 0, e->d_reclen - header));
            if (!strcmp(e->d_name, "result"))
                ++found;
            pos += e->d_reclen;
        }
    }
    CHECK(found == 1);
}

struct shared {
    int alias, copy;
};

static void *worker(void *arg)
{
    struct shared *s = arg;
    expect(s->alias, "ef");
    s->copy = fcntl(s->alias, F_DUPFD_CLOEXEC, 16);
    CHECK(s->copy >= 16 && !close(s->alias));
    CHECK(!fcntl(s->copy, F_SETFL, O_APPEND));
    check_library();
    return s;
}

static void aliases(int fd, int dir)
{
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    struct shared s = {.alias = dup(fd)};
    CHECK(s.alias >= 0 && fcntl(s.alias, F_GETFD) == 0);
    pthread_t t;
    CHECK(!pthread_create(&t, NULL, worker, &s));
    void *value;
    CHECK(!pthread_join(t, &value) && value == &s);
    CHECK(fcntl(s.alias, F_GETFD) == -1 && errno == EBADF);
    CHECK(fcntl(s.copy, F_GETFD) == FD_CLOEXEC);
    CHECK(lseek(fd, 0, SEEK_CUR) == 6);
    CHECK((fcntl(fd, F_GETFL) & (O_ACCMODE | O_APPEND)) == (O_RDWR | O_APPEND));
    CHECK(lseek(s.copy, 0, SEEK_SET) == 0 && write(fd, "!", 1) == 1);
    CHECK(lseek(s.copy, 0, SEEK_CUR) == 7);
    int other = fcntl(fd, F_DUPFD, 12);
    CHECK(other >= 12 && fcntl(other, F_GETFD) == 0);
    CHECK(!fcntl(other, F_SETFD, FD_CLOEXEC));
    CHECK(dup2(other, other) == other && fcntl(other, F_GETFD) == FD_CLOEXEC);
    CHECK(dup3(other, other, O_CLOEXEC) == -1 && errno == EINVAL);

    int target = openat(dir, "name", O_RDONLY | O_CLOEXEC);
    CHECK(target >= 0);
    CHECK(dup2(-1, target) == -1 && errno == EBADF);
    CHECK(fcntl(target, F_GETFD) == FD_CLOEXEC);
    CHECK(dup2(other, target) == target && fcntl(target, F_GETFD) == 0);
    CHECK(lseek(target, 0, SEEK_SET) == 0);
    expect(other, "ab");
    CHECK(dup3(fd, target, O_CLOEXEC) == target && fcntl(target, F_GETFD) == FD_CLOEXEC);
    expect(target, "XYef!");
    CHECK(!close(target) && !close(other) && !close(s.copy));
}

static void exercise(const char *path, const char *name)
{
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dir >= 0);
    int source = openat(dir, "name", O_RDONLY);
    CHECK(source >= 0);
    expect(source, name);
    CHECK(openat(source, "result", O_RDONLY) == -1 && errno == ENOTDIR);
    CHECK(!close(source));
    int fd = openat(dir, "result", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    CHECK(fd >= 0);
    CHECK(openat(dir, "result", O_CREAT | O_EXCL | O_RDWR, 0600) == -1 && errno == EEXIST);
    CHECK(write(fd, "ab", 2) == 2);
    struct iovec pieces[] = {{"cd", 2}, {"efgh", 4}};
    CHECK(writev(fd, pieces, 2) == 6);
    CHECK(pwrite(fd, "XY", 2, 2) == 2);
    char buf[8];
    CHECK(pread(fd, buf, sizeof(buf), 0) == 8 && !memcmp(buf, "abXYefgh", 8));
    CHECK(lseek(fd, 0, SEEK_CUR) == 8);
    CHECK(!ftruncate(fd, 6));
    struct stat st;
    CHECK(!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size == 6);
    CHECK(lseek(fd, -6, SEEK_END) == 0);
    struct iovec parts[] = {{buf, 1}, {buf + 4, 3}};
    CHECK(readv(fd, parts, 2) == 4 && buf[0] == 'a' && !memcmp(buf + 4, "bXY", 3));
    aliases(fd, dir);
    CHECK(!fdatasync(fd) && !fsync(fd));
    CHECK(!fstat(fd, &st) && st.st_size == 7);
    CHECK(!close(fd) && close(fd) == -1 && errno == EBADF);
    CHECK(!close(dir));
    /* A freshly opened directory sees the file on snapshotting backends. */
    dir = open(path, O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0);
    directory(dir);
    CHECK(!close(dir));
}

/* A kwfilefs read can span multiple transfer slots without exposing the
 * chunk boundaries. Cover EOF, an inaccessible suffix and file position. */
static void large_reads(const char *path)
{
    enum { chunk = 65536, length = 3 * chunk + 177 };
    static unsigned char src[length], dst[length + 1];
    int dir = open(path, O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0);
    int fd = openat(dir, "large", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0);
    for (size_t i = 0; i < length; ++i)
        src[i] = (i / chunk) * 13 + i % 251;
    for (size_t i = 0; i < length; i += chunk) {
        size_t n = length - i < chunk ? length - i : chunk;
        CHECK(write(fd, src + i, n) == (ssize_t)n);
    }
    CHECK(lseek(fd, 3, SEEK_SET) == 3);
    memset(dst, 0x55, sizeof(dst));
    CHECK(pread(fd, dst, length, 7) == length - 7);
    CHECK(!memcmp(src + 7, dst, length - 7) && dst[length - 7] == 0x55);
    CHECK(lseek(fd, 0, SEEK_CUR) == 3);
    CHECK(read(fd, dst, length - 3) == length - 3 && !memcmp(src + 3, dst, length - 3));
    CHECK(lseek(fd, 0, SEEK_CUR) == length && read(fd, dst, 1) == 0);

    unsigned char *area = mmap(NULL, 2 * chunk, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED && !mprotect(area + chunk, chunk, PROT_NONE));
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, area, 2 * chunk) == chunk && !memcmp(area, src, chunk));
    CHECK(lseek(fd, 0, SEEK_CUR) == chunk);
    CHECK(!munmap(area, 2 * chunk));
    CHECK(!close(fd) && !unlinkat(dir, "large", 0) && !close(dir));
}

static void reuse_stdio(void)
{
    int saved[3];
    for (int i = 0; i < 3; i++) {
        saved[i] = fcntl(i, F_DUPFD_CLOEXEC, 12);
        CHECK(saved[i] >= 12);
    }
    errors = saved[2];
    for (int i = 0; i < 3; i++) {
        CHECK(!close(i));
        CHECK(open("result", O_RDWR | O_CLOEXEC) == i);
        expect(i, "abXYef!");
        CHECK(write(i, "x", 1) == 1 && !ftruncate(i, 7));
        check_library();
    }
    for (int i = 0; i < 3; i++) {
        CHECK(dup2(saved[i], i) == i && fcntl(i, F_GETFD) == 0);
        if (i == 2)
            errors = 2;
        CHECK(!close(saved[i]));
    }
}

/* The Guest and Host can have different RLIMIT_NOFILE values. A reserved
 * Host number beyond the Guest limit must be returned without dispatching
 * a destructive open, and both sides must subsequently reuse the hole. */
static int exhausted(const char *rw)
{
    CHECK(!chdir(rw));
    int fd = open("name", O_RDONLY);
    CHECK(fd == 3);
    for (int i = 4; i < 32; i++)
        CHECK(dup(fd) == i);
    CHECK(dup(fd) == -1 && errno == EMFILE);
    CHECK(open("name", O_WRONLY | O_TRUNC) == -1 && errno == EMFILE);
    CHECK(open("never", O_WRONLY | O_CREAT, 0600) == -1 && errno == EMFILE);
    CHECK(open(LIBM, O_RDONLY) == -1 && errno == EMFILE);
    CHECK(!close(15));
    CHECK(open("name", O_RDONLY) == 15);
    expect(15, "export");
    CHECK(!close(15));
    library = open(LIBM, O_RDONLY);
    CHECK(library == 15);
    check_library();
    CHECK(!close(library));
    CHECK(dup(fd) == 15);
    expect(15, "export");
    for (int i = 3; i < 32; i++)
        CHECK(!close(i));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "exhausted"))
        return exhausted(argv[2]);
    CHECK(argc == 5);
    int direct = !strcmp(argv[1], "direct");
    CHECK(direct || !strcmp(argv[1], "guest"));
    /* Descriptor 0 is already one byte into source. Descriptor 1 shares
     * its offset on report with the shell before and after the native program. */
    CHECK(fcntl(0, F_GETFD) == 0 && fcntl(1, F_GETFD) == 0);
    library = open(LIBM, O_RDONLY | O_CLOEXEC);
    CHECK(library == 3);
    check_library();
    expect(0, "bc");
    CHECK(write(1, "native", 6) == 6);

    int dir = open(argv[4], O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0);
    int ro = openat(dir, "name", O_RDONLY);
    CHECK(ro >= 0);
    expect(ro, "export");
    CHECK(!close(ro));
    int rejected = direct ? EACCES : EROFS;
    CHECK(openat(dir, "name", O_WRONLY) == -1 && errno == rejected);
    CHECK(openat(dir, "denied", O_CREAT | O_WRONLY, 0644) == -1 && errno == rejected);
    CHECK(!close(dir));

    /* A real host file exists under this absolute guest directory. */
    dir = open(argv[2], O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0 && openat(dir, "host-only", O_RDONLY) == -1 && errno == ENOENT);
    CHECK(!close(dir));
    char absolute[4096];
    CHECK(snprintf(absolute, sizeof(absolute), "%s/host-only", argv[2]) < (int)sizeof(absolute));
    CHECK(open(absolute, O_RDONLY) == -1 && errno == ENOENT);
    CHECK(openat(-1, "name", O_RDONLY) == -1 && errno == EBADF);
    CHECK(open("host-only", O_RDONLY) == -1 && errno == ENOENT);
#ifdef SYS_open
    int raw = syscall(SYS_open, "name", O_RDONLY, 0);
    CHECK(raw >= 0);
    expect(raw, "local");
    CHECK(!close(raw));
#endif
    int created = creat("made", 0644);
    CHECK(created >= 0 && write(created, "created", 7) == 7 && !close(created));
    exercise(".", "local");
    exercise(argv[3], "export");
    large_reads(argv[3]);
    reuse_stdio();
    CHECK(!close(library));
    CHECK(open("made", O_RDONLY) == library); /* Reuse the retired Host FD. */
    expect(library, "created");
    /* Leave a live Guest descriptor for exit cleanup. */
    CHECK(write(2, "errors\n", 7) == 7);
    return 63;
}
