/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include <asm/unistd.h>
#include "raw.h"

static void interrupted(int sig)
{
    sys(exit_group, sig == 10 ? 73 : 74, 0, 0);
    __builtin_unreachable();
}

void _start(void)
{
    static const struct {
        void (*handler)(int);
        unsigned long flags, restorer, mask;
    } action = {
        .handler = interrupted,
#ifdef __x86_64__
        /* SA_RESTORER is required on x86. The handler never returns. */
        .flags = 0x04000000, .restorer = (unsigned long)interrupted,
#endif
    };
    static char byte;
    long rc = call(__NR_rt_sigaction, 10, (long)&action, 0, 8, 0, 0);
    if (!rc)
        rc = sys(read, 0, &byte, 1);
    sys(exit_group, rc == -12 ? 12 : rc ? 75 : 0, 0, 0);
    __builtin_unreachable();
}
