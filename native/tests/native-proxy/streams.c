/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Exercise the application ABI without libc choosing a fallback.
 * Input and output are regular files in the Guest's /tmp. */
#include <asm/unistd.h>
#include <asm/stat.h>
#include <asm/fcntl.h>
#include <asm/ioctls.h>
#include <linux/uio.h>
#include "raw.h"

#ifdef __x86_64__
_Static_assert(sizeof(struct stat) == 144, "x86-64 stat");
#else
_Static_assert(sizeof(struct stat) == 128, "AArch64 stat");
#endif

struct checked {
    long before;
    struct stat st;
    long after;
};

static long getstat(int fd, struct stat *st)
{
    return call(__NR_newfstatat, fd, (long)"", (long)st, 0x1000, 0, 0);
}

static int run(void)
{
    static struct checked a = { .before = 42, .after = 17 }, b = { .before = 9, .after = 1 };
    check(sys(fstat, 0, &a.st, 0) == 0);
    check(getstat(0, &b.st) == 0);
    check(a.before == 42 && a.after == 17 && b.before == 9 && b.after == 1);
    check(a.st.st_mode == b.st.st_mode && (a.st.st_mode & 0170000) == 0100000);
    check(a.st.st_dev == b.st.st_dev && a.st.st_ino && a.st.st_ino == b.st.st_ino);
    check(a.st.st_nlink == 1 && b.st.st_nlink == 1 && a.st.st_uid == b.st.st_uid);
    check(a.st.st_size == 11 && b.st.st_size == 11 && a.st.st_blksize > 0);
    check(a.st.st_mtime == b.st.st_mtime && a.st.st_mtime_nsec == b.st.st_mtime_nsec);
    check(sys(fstat, -1, &a.st, 0) == -9 && a.st.st_size == 11);
    check(sys(fstat, 1, 1, 0) == -14 && getstat(1, (void *)1) == -14);
    check(call(__NR_newfstatat, 0, 1, (long)&a.st, 0x1000, 0, 0) == -14);
    check((sys(fcntl, 0, F_GETFL, 0) & O_ACCMODE) == O_RDONLY);
    check((sys(fcntl, 1, F_GETFL, 0) & O_ACCMODE) == O_WRONLY);
    check(sys(fcntl, 1, F_GETFD, 0) == 0);
    check(sys(fcntl, 1, F_SETFD, FD_CLOEXEC) == 0);
    check(sys(fcntl, 1, F_GETFD, 0) == FD_CLOEXEC);
    check(sys(fcntl, 1, F_SETFL, O_NONBLOCK) == 0);
    check((sys(fcntl, 1, F_GETFL, 0) & O_NONBLOCK) != 0);
    int left[2] = {-1, 123};
    check(sys(ioctl, 0, FIONREAD, (long)left) == 0 && left[0] == 11 && left[1] == 123);
    check(sys(ioctl, 0, FIONREAD, 1) == -14);
    check(sys(ioctl, 0, TIOCGWINSZ, 1) == -25);
    check(sys(ioctl, 0, TCGETS, 1) == -25);
    check(sys(readv, 0, 0, 0) == 0 && sys(writev, 1, 0, 0) == 0);
    check(sys(readv, 0, 1, 1) == -14 && sys(writev, 1, 1, 1) == -14);
    check(sys(readv, 0, 0, 1025) == -22 && sys(writev, 1, 0, -1) == -22);
    char text[16] = {0};
    struct iovec vec[3] = { {text, (unsigned long)-1}, {0, 0}, {text + 6, 9} };
    check(sys(readv, 0, vec, 1) == -22 && sys(writev, 1, vec, 1) == -22);
    vec[0].iov_len = 5;
    text[5] = '!';
    text[12] = '?';
    check(sys(readv, 0, vec, 3) == 11);
    check(text[0] == 'h' && text[4] == 'o' && text[5] == '!' && text[6] == ' ');
    check(text[11] == 'd' && text[12] == '?');
    check(sys(readv, 0, vec, 3) == 0);
    vec[2].iov_len = 6;
    check(sys(writev, 1, vec, 3) == 11);
    check(sys(fstat, 1, &b.st, 0) == 0 && b.st.st_size == 11);
    check(sys(ioctl, 0, FIONREAD, (long)left) == 0 && left[0] == 0);
    long addr = call(__NR_mmap, 0, 8192, 3, 0x22, -1, 0);
    check(addr > 0 && sys(mprotect, addr + 4096, 4096, 0) == 0);
    *(char *)(addr + 4095) = '+';
    vec[0].iov_base = (void *)(addr + 4095);
    vec[0].iov_len = 2;
    check(sys(writev, 1, vec, 1) == 1);
    vec[0].iov_base = (void *)(addr + 4096);
    check(sys(writev, 1, vec, 1) == -14);
    check(sys(munmap, addr, 8192, 0) == 0);
    return 0;
}

#ifdef __x86_64__
asm(".global _start\n_start: call entry");
#else
asm(".global _start\n_start: b entry");
#endif

void entry(void)
{
    sys(exit, run(), 0, 0);
    __builtin_unreachable();
}
