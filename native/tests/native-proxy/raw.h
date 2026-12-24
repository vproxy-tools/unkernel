/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static inline long call(long nr, long a, long b, long c, long d, long e, long f)
{
#ifdef __aarch64__
    register long x0 asm("x0") = a, x1 asm("x1") = b, x2 asm("x2") = c;
    register long x3 asm("x3") = d, x4 asm("x4") = e, x5 asm("x5") = f;
    register long x8 asm("x8") = nr;
    asm volatile("svc 0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4),
                 "r"(x5), "r"(x8) : "memory", "cc");
    return x0;
#else
    register long r10 asm("r10") = d, r8 asm("r8") = e, r9 asm("r9") = f;
    asm volatile("syscall" : "+a"(nr) : "D"(a), "S"(b), "d"(c), "r"(r10),
                 "r"(r8), "r"(r9) : "rcx", "r11", "memory", "cc");
    return nr;
#endif
}

#define sys(n, a, b, c) call(__NR_##n, (a), (long)(b), (c), 0, 0, 0)
#define check(expr) do { if (!(expr)) return __LINE__; } while (0)
