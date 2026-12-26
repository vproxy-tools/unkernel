/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "paths.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static const char *base;
static int guest;

static void absolute(char *out, const char *suffix)
{
    int n = snprintf(out, PATH_MAX, "%s%s", base, suffix);
    CHECK(n > 0 && n < PATH_MAX);
}

static void cwd(const char *suffix)
{
    char buf[PATH_MAX], path[PATH_MAX];
    absolute(path, suffix);
    FAILS(syscall(SYS_getcwd, buf, 1), ERANGE);
    CHECK(getcwd(buf, sizeof(buf)) == buf && !strcmp(buf, path));
}

static void expect(int dir, const char *name, const char *text)
{
    int fd = openat(dir, name, O_RDONLY);
    char buf[64];
    CHECK(fd >= 0);
    CHECK(read(fd, buf, sizeof(buf)) == (ssize_t)strlen(text));
    CHECK(!memcmp(buf, text, strlen(text)) && !close(fd));
}

static void copy(int from, const char *source, int to, const char *dest)
{
    int src = openat(from, source, O_RDONLY);
    int dst = openat(to, dest, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(src >= 0 && dst >= 0);
    char buf[4096];
    for (;;) {
        ssize_t count = read(src, buf, sizeof(buf));
        CHECK(count >= 0);
        if (!count)
            break;
        for (ssize_t pos = 0; pos < count;) {
            ssize_t n = write(dst, buf + pos, count - pos);
            CHECK(n > 0);
            pos += n;
        }
    }
    CHECK(!fsync(dst) && !close(dst) && !close(src));
}

static void null_paths(int dir, int fd)
{
    struct stat st;
    struct statx sx;
    struct statfs fs;
    char buf[16];

    FAILS(chdir(""), ENOENT);
    FAILS(syscall(SYS_newfstatat, fd, "", &st, 0), ENOENT);
    FAILS(syscall(SYS_faccessat2, fd, "", F_OK, 0), ENOENT);
    FAILS(syscall(SYS_fchmodat2, fd, "", 0600, 0), ENOENT);
    FAILS(syscall(SYS_fchownat, fd, "", -1, -1, 0), ENOENT);
    FAILS(syscall(SYS_statfs, "", &fs), ENOENT);
    FAILS(syscall(SYS_readlinkat, dir, "", buf, sizeof(buf)), ENOENT);
    FAILS(syscall(SYS_mkdirat, dir, "", 0700), ENOENT);
    FAILS(syscall(SYS_unlinkat, dir, "", 0), ENOENT);

    FAILS(syscall(SYS_newfstatat, fd, NULL, &st, 0), EFAULT);
    if (guest) CHECK(!syscall(SYS_newfstatat, fd, NULL, &st, AT_EMPTY_PATH));
    FAILS(syscall(SYS_statx, fd, NULL, 0, STATX_BASIC_STATS, &sx), EFAULT);
    if (guest) CHECK(!syscall(SYS_statx, fd, NULL, AT_EMPTY_PATH, STATX_BASIC_STATS, &sx));
    FAILS(syscall(SYS_faccessat, fd, NULL, F_OK), EFAULT);
    FAILS(syscall(SYS_faccessat2, fd, NULL, F_OK, 0), EFAULT);
    if (guest) CHECK(!syscall(SYS_faccessat2, fd, NULL, F_OK, AT_EMPTY_PATH));
    FAILS(syscall(SYS_fchmodat2, fd, NULL, 0600, 0), EFAULT);
    if (guest) CHECK(!syscall(SYS_fchmodat2, fd, NULL, 0600, AT_EMPTY_PATH));
    FAILS(syscall(SYS_fchownat, fd, NULL, -1, -1, 0), EFAULT);
    if (guest) CHECK(!syscall(SYS_fchownat, fd, NULL, -1, -1, AT_EMPTY_PATH));
    FAILS(syscall(SYS_statfs, NULL, &fs), EFAULT);
    FAILS(syscall(SYS_readlinkat, dir, NULL, buf, sizeof(buf)), EFAULT);

    FAILS(syscall(SYS_mkdirat, dir, NULL, 0700), EFAULT);
    FAILS(syscall(SYS_mknodat, dir, NULL, 0600, 0), EFAULT);
    FAILS(syscall(SYS_unlinkat, dir, NULL, 0), EFAULT);
    FAILS(syscall(SYS_symlinkat, NULL, dir, "null-target"), EFAULT);
    FAILS(syscall(SYS_symlinkat, "file", dir, NULL), EFAULT);
    FAILS(syscall(SYS_linkat, dir, NULL, dir, "null-old", 0), EFAULT);
    FAILS(syscall(SYS_linkat, dir, "file", dir, NULL, 0), EFAULT);
    FAILS(syscall(SYS_renameat2, dir, NULL, dir, "null-old", 0), EFAULT);
    FAILS(syscall(SYS_renameat2, dir, "file", dir, NULL, 0), EFAULT);
}

static void metadata(int dir, int fd)
{
    struct stat st, orig;
    CHECK(!stat("file", &orig) && S_ISREG(orig.st_mode) && (orig.st_mode & 0777) == 0600);
    CHECK(!access("file", R_OK | W_OK));
    CHECK(!syscall(SYS_faccessat, dir, "file", R_OK));
    CHECK(!syscall(SYS_faccessat2, dir, "file", R_OK, AT_EACCESS));
    CHECK(!syscall(SYS_faccessat2, fd, "", F_OK, AT_EMPTY_PATH));
    FAILS(syscall(SYS_faccessat2, dir, "file", 8, 0), EINVAL);
    CHECK(!chmod("file", 0644) && !stat("file", &st) && (st.st_mode & 0777) == 0644);
    CHECK(!fchmod(fd, 0640) && !fstat(fd, &st) && (st.st_mode & 0777) == 0640);
    CHECK(!fchmodat(dir, "file", 0604, 0));
    CHECK(!fstatat(dir, "file", &st, 0) && (st.st_mode & 0777) == 0604);
    CHECK(!syscall(SYS_fchmodat2, fd, "", 0600, AT_EMPTY_PATH));
    CHECK(!chown("file", -1, -1) && !fchown(fd, -1, -1));
    CHECK(!fchownat(dir, "file", -1, -1, 0));
    CHECK(!truncate("file", 4));
    CHECK(!syscall(SYS_newfstatat, fd, "", &st, AT_EMPTY_PATH));
    CHECK(st.st_uid == orig.st_uid && st.st_gid == orig.st_gid && st.st_size == 4);
    CHECK(st.st_ino == orig.st_ino && (st.st_mode & 0777) == 0600);

    struct statx sx;
    CHECK(!syscall(SYS_statx, dir, "file", 0, STATX_BASIC_STATS, &sx));
    CHECK((sx.stx_mask & STATX_SIZE) && sx.stx_size == 4 && sx.stx_ino == st.st_ino);
    CHECK(S_ISREG(sx.stx_mode) && (sx.stx_mode & 0777) == 0600);
    CHECK(!syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_SIZE, &sx) && sx.stx_size == 4);
    null_paths(dir, fd);
}

static void filesystem(int dir, int fd, int kwfile)
{
    struct statfs fs, by_fd;
    const struct timespec times[] = {{1700000000, 0}, {1700000001, 0}};
    const struct timespec omit[] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};
    CHECK(!utimensat(dir, "file", omit, 0));
    if (kwfile) {
        FAILS(statfs("file", &fs), EOPNOTSUPP);
        FAILS(fstatfs(fd, &by_fd), EOPNOTSUPP);
        FAILS(utimensat(dir, "file", times, 0), EOPNOTSUPP);
        FAILS(futimens(fd, times), EOPNOTSUPP);
        FAILS(utimensat(dir, NULL, times, 0), EOPNOTSUPP);
        FAILS(utimensat(dir, NULL, times, AT_EMPTY_PATH), EINVAL);
        FAILS(link("file", "hard"), EOPNOTSUPP);
        FAILS(linkat(dir, "file", dir, "hard", 0), EOPNOTSUPP);
        FAILS(access("hard", F_OK), ENOENT);
        return;
    }
    CHECK(!statfs("file", &fs) && !fstatfs(fd, &by_fd));
    CHECK(fs.f_type == by_fd.f_type && fs.f_bsize > 0 && fs.f_bsize == by_fd.f_bsize);
    CHECK(!utimensat(dir, NULL, times, 0));
    FAILS(utimensat(dir, NULL, times, AT_EMPTY_PATH), EINVAL);
    struct stat st;
    CHECK(!utimensat(dir, "file", times, 0) && !fstat(fd, &st));
    CHECK(st.st_mtim.tv_sec == times[1].tv_sec);
    CHECK(!futimens(fd, times));
    CHECK(!link("file", "hard") && !linkat(dir, "hard", dir, "hard2", 0));
    CHECK(!stat("file", &st) && st.st_nlink == 3);
    CHECK(!unlink("hard") && !unlinkat(dir, "hard2", 0));
}

static void exercise(int root, int kwfile, const char *moved)
{
    mode_t old = umask(0077);
    CHECK(!mkdirat(root, "before", 0777));
    int dir = openat(root, "before", O_RDONLY | O_DIRECTORY);
    struct stat st;
    CHECK(dir >= 0 && !fstat(dir, &st) && (st.st_mode & 0777) == 0700);
    CHECK(!fchdir(dir));
    CHECK(!renameat(root, "before", root, "after"));
    cwd(moved);
    int fd = openat(dir, "file", O_RDWR | O_CREAT | O_EXCL, 0666);
    CHECK(fd >= 0 && write(fd, "body-tail", 9) == 9);
    CHECK(umask(old) == 0077);
    metadata(dir, fd);
    filesystem(dir, fd, kwfile);
    CHECK(!close(fd));

    CHECK(!mkdir("sub", 0700) && !symlink("../file", "sub/rel"));
    CHECK(!symlinkat("sub/rel", dir, "chain"));
    CHECK(!lchown("chain", -1, -1));
    CHECK(!lstat("chain", &st) && S_ISLNK(st.st_mode));
    CHECK(!fstatat(dir, "chain", &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode));
#ifdef SYS_stat
    CHECK(!syscall(SYS_stat, "file", &st) && S_ISREG(st.st_mode));
    CHECK(!syscall(SYS_lstat, "chain", &st) && S_ISLNK(st.st_mode));
#endif
    char buf[16];
    CHECK(readlink("chain", buf, sizeof(buf)) == 7 && !memcmp(buf, "sub/rel", 7));
    if (!kwfile) {
        int linkfd = openat(dir, "chain", O_PATH | O_NOFOLLOW);
        CHECK(linkfd >= 0);
        CHECK(readlinkat(linkfd, "", buf, sizeof(buf)) == 7 && !memcmp(buf, "sub/rel", 7));
        CHECK(!close(linkfd));
    }
    CHECK(readlinkat(dir, "sub/rel", buf, 2) == 2 && !memcmp(buf, "..", 2));
    CHECK(!stat("chain", &st) && S_ISREG(st.st_mode) && st.st_size == 4);
    expect(dir, "chain", "body");
    CHECK(!rename("file", "temp"));
    FAILS(stat("chain", &st), ENOENT);
    FAILS(renameat2(dir, "temp", dir, "chain", RENAME_NOREPLACE), EEXIST);
    CHECK(!renameat2(dir, "temp", dir, "file", RENAME_NOREPLACE));
    expect(dir, "sub/../file", "body");
    FAILS(rmdir("sub"), ENOTEMPTY);
    CHECK(!unlinkat(dir, "chain", 0) && !unlink("sub/rel") && !rmdir("sub"));
    CHECK(!mkdirat(dir, "empty", 0700) && !unlinkat(dir, "empty", AT_REMOVEDIR));
    CHECK(!chdir("..") && !chdir(".."));
    cwd("");
    CHECK(!close(dir));
}

static void boundaries(int local, int rw, int ro, int p9)
{
    char path[PATH_MAX];
    absolute(path, "/local/name");
    CHECK(!symlinkat("../rw/name", local, "in"));
    CHECK(!symlinkat(path, rw, "out"));
    CHECK(!symlinkat("../local/name", rw, "relative"));
    CHECK(!symlinkat("../p9/name", rw, "nine"));
    expect(local, "in", "export");
    expect(rw, "out", "local");
    expect(rw, "relative", "local");
    expect(rw, "nine", "9p");
    expect(rw, "after/../../local/name", "local");
    struct stat st;
    FAILS(fstatat(rw, "missing/../name", &st, 0), ENOENT);
    CHECK(!symlinkat("loop", rw, "loop"));
    FAILS(fstatat(rw, "loop", &st, 0), ELOOP);
    CHECK(!unlinkat(rw, "loop", 0));

    if (guest) {
        FAILS(renameat(local, "name", rw, "name"), EXDEV);
        FAILS(renameat(rw, "name", p9, "name"), EXDEV);
        FAILS(renameat(rw, "name", ro, "name"), EXDEV);
        FAILS(mkdirat(ro, "denied", 0700), EROFS);
        FAILS(fchmodat(ro, "name", 0600, 0), EROFS);
        FAILS(symlinkat("name", ro, "denied"), EROFS);
        FAILS(unlinkat(ro, "name", 0), EROFS);
        absolute(path, "/ro/name");
        FAILS(truncate(path, 0), EROFS);
    }
    expect(local, "name", "local");
    expect(rw, "name", "export");
    expect(ro, "name", "export");
    expect(p9, "name", "9p");
    absolute(path, "/rw/host-only");
    FAILS(stat(path, &st), ENOENT);
    FAILS(truncate(path, 0), ENOENT);
    FAILS(unlinkat(rw, "host-only", 0), ENOENT);
    FAILS(renameat(rw, "host-only", rw, "lost"), ENOENT);
}

static void proc_links(void)
{
    char buf[PATH_MAX], cwd[PATH_MAX];
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL);
    int n = readlink("/proc/self/exe", buf, sizeof(buf));
    CHECK(n > 0 && n >= 6 && !memcmp(buf + n - 6, "/paths", 6));
    CHECK(readlink("/proc/self/cwd", buf, sizeof(buf)) == (int)strlen(cwd));
    CHECK(!memcmp(buf, cwd, strlen(cwd)));
    CHECK(readlink("/proc/self/root", buf, sizeof(buf)) == 1 && buf[0] == '/');
}

int main(int argc, char **argv)
{
    CHECK(argc == 3 && (!strcmp(argv[1], "direct") || !strcmp(argv[1], "guest")));
    guest = !strcmp(argv[1], "guest");
    base = argv[2];
    cwd("/local");
    CHECK(!chdir(".."));
    int local = open("local", O_RDONLY | O_DIRECTORY);
    int rw = open("rw", O_RDONLY | O_DIRECTORY);
    int ro = open("ro", O_RDONLY | O_DIRECTORY);
    int p9 = open("p9", O_RDONLY | O_DIRECTORY);
    CHECK(local >= 0 && rw >= 0 && ro >= 0 && p9 >= 0);
    exercise(local, 0, "/local/after");
    exercise(rw, guest, "/rw/after");
    boundaries(local, rw, ro, p9);
    copy(rw, "source", local, "inbound");
    copy(local, "inbound", rw, "return");
    copy(local, "inbound", p9, "output");
    copy(p9, "output", local, "again");
    copy(local, "again", rw, "roundtrip");
    proc_links();
    CHECK(!close(p9) && !close(ro) && !close(rw) && !close(local));
    CHECK(puts("PASS-PATHS") >= 0);
    return 0;
}
