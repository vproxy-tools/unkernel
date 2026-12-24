/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Static native test application with no libc. */
#include <asm/unistd.h>
#include "raw.h"

static inline int run(void)
{
    static char area[8192] __attribute__((aligned(4096)));
    char *buf = area + 4094;
    buf[11] = '!';
    long got = sys(read, 0, buf, 11);
    if (got == -9) {
        check(sys(close, 0, 0, 0) == -9);
        check(sys(write, 1, "closed", 6) == 6);
        sys(exit_group, 43, 0, 0);
        __builtin_unreachable();
    }
    check(got == 11);
    check(buf[11] == '!');
    check(sys(write, 1, buf, 11) == 11);
    check(sys(write, 2, "marke", 5) == 5);
    check(sys(read, 0, 1, 1) == -14);
    check(sys(read, 0, buf, 512) == 2);
    check(buf[0] == 'a' && buf[1] == 'b');
    check(sys(read, 0, buf, -1) == -14);
    check(sys(read, 0, 1, 1) == 0);
    check(sys(read, 0, 0, 0) == 0);
    check(sys(write, 1, 0, 0) == 0);
    check(sys(write, 1, 1, 1) == -14);
    check(sys(read, -1, 0, 1) == -9);
    check(sys(close, 3, 0, 0) == -9);
    check(sys(getpid, 0, 0, 0) == sys(gettid, 0, 0, 0));
    check(call(__NR_mmap, 0, 4096, 1, 2, 0, 0) == -19); /* pipe: ENODEV */
    long addr = call(__NR_mmap, 0, 8192, 3, 0x22, -1, 0);
    check(addr > 0);
    *(volatile int *)addr = 42;
    check(sys(mprotect, addr, 4096, 1) == 0);
    check(*(volatile int *)addr == 42);
    check(sys(mprotect, addr + 1, 4096, 1) == -22);
    check(sys(mprotect, addr, 4096, 3) == 0);
    *(volatile char *)(addr + 4095) = 'r';
    check(sys(mprotect, addr + 4096, 4096, 0) == 0);
    check(sys(write, 2, addr + 4095, 2) == 1);
    check(sys(close, 2, 0, 0) == 0);
    check(sys(write, 2, buf, 1) == -9);
    check(sys(close, 2, 0, 0) == -9);
    check(sys(mprotect, addr + 4096, 4096, 3) == 0);
    addr = call(__NR_mremap, addr, 8192, 16384, 1, 0, 0);
    check(addr > 0 && *(volatile int *)addr == 42);
    check(sys(madvise, addr, 4096, 4) == 0);
    check(!*(volatile int *)addr);
    check(sys(munmap, addr, 16384, 0) == 0);
    check(sys(brk, 0, 0, 0) > 0);
    return 42;
}

void _start(void)
{
    sys(exit, run(), 0, 0);
    __builtin_unreachable();
}
