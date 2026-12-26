/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* The exact same probe can run in either mode on AArch64. */
#include "raw.h"

#ifdef __aarch64__
asm(".global _start\n_start: mov x0, sp\nb entry");
#define NR_write 64
#define NR_exit 93
#define NR_prctl 167
#define NR_read 63
#define NR_openat 56
#define NR_fcntl 25
#else
asm(".global _start\n_start: mov %rsp, %rdi\ncall entry");
#define NR_write 1
#define NR_exit 60
#define NR_prctl 157
#define NR_read 0
#define NR_openat 257
#define NR_fcntl 72
#endif

static int equal(const char *a, const char *b)
{
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

static int run(long argc, char **argv, char **envp)
{
#ifdef GUEST_HELPER
    if (argc == 2 && equal(argv[1], "proc-fault")) {
        long fd = call(56, -100, (long)"/proc/self/oom_score_adj", 0, 0, 0, 0);
        check(fd >= 0);
        check(call(63, fd, 1, 1, 0, 0, 0) == -14);
        check(call(57, fd, 0, 0, 0, 0, 0) == 0);
        return 0;
    }
    if (argc >= 3 && equal(argv[1], "unpriv")) {
        /* Drop all guest credentials before crossing into native mode.
         * Check the two 32-bit effective capability words with capget. */
        unsigned header[2] = {0x20080522, 0}, caps[6] = {0};
        check(!call(159, 0, 0, 0, 0, 0, 0)); /* setgroups */
        check(!call(144, 65534, 0, 0, 0, 0, 0)); /* setgid */
        check(!call(146, 65534, 0, 0, 0, 0, 0)); /* setuid */
        check(call(174, 0, 0, 0, 0, 0, 0) == 65534);
        check(!call(90, (long)header, (long)caps, 0, 0, 0, 0));
        check(!caps[0] && !caps[3]);
        return -call(221, (long)argv[2], (long)(argv + 2), (long)envp, 0, 0, 0);
    }
    if (argc == 3) {
        char *args[] = { "/bin/false", 0, 0 };
        long fd = -100, flags = 0;
        const char *path = argv[2];
        if (equal(argv[1], "umount")) {
            check(call(39, (long)path, 0, 0, 0, 0, 0) == -16); /* EBUSY */
            check(call(39, (long)path, 2, 0, 0, 0, 0) == 0); /* MNT_DETACH */
            return 0;
        } else if (equal(argv[1], "inherit")) {
            /* Non-CLOEXEC FDs >= 3 cannot cross EMU -> Native. Verify
             * EOPNOTSUPP, then mark CLOEXEC and confirm exec succeeds. */
            long src = call(56, -100, (long)"/tmp/inherited", 0, 0, 0, 0);
            check(src >= 3 && src < 64);
            long rej = call(281, fd, (long)path, (long)args, (long)envp, flags, 0);
            check(rej == -95); /* EOPNOTSUPP */
            check(call(25, src, 2, 1, 0, 0, 0) == 0); /* F_SETFD FD_CLOEXEC */
            args[1] = "inherited";
        } else if (equal(argv[1], "dir")) {
            fd = call(56, -100, (long)"/rx", 0x280000, 0, 0, 0);
            check(fd >= 0);
        } else if (equal(argv[1], "fd") || equal(argv[1], "replace")) {
            fd = call(56, -100, (long)path, 0x280000, 0, 0, 0);
            check(fd >= 0);
            if (equal(argv[1], "replace")) {
                /* Let a second process replace the name while we hold the FD. */
                long tmp = call(56, -100, (long)"/x/opened", 0101 | 0x80000, 0600, 0, 0);
                check(tmp >= 0);
                long ready;
                do {
                    ready = call(56, -100, (long)"/x/replaced", 0x80000, 0, 0, 0);
                } while (ready == -2);
                check(ready >= 0);
            }
            flags = 0x1000;
            path = "";
        } else if (equal(argv[1], "nofollow"))
            flags = 0x100;
        /* A failed exec must leave this image alive with the right errno. */
        long rc = call(281, fd, (long)path, (long)args, (long)envp, flags, 0);
        return rc < 0 && rc > -126 ? -rc : 125;
    }
#endif
    if (argc == 2 && equal(argv[1], "hold")) {
        long fd = call(NR_openat, -100, (long)"/held/marker", 0, 0, 0, 0);
        char buf[5] = {0};
        check(fd >= 3);
        check(call(NR_write, 1, (long)"ready\n", 6, 0, 0, 0) == 6);
        check(call(NR_read, 0, (long)buf, 1, 0, 0, 0) == 1 && buf[0] == 'x');
        check(call(NR_openat, -100, (long)"/held/marker", 0, 0, 0, 0) == -2);
        check(call(NR_read, fd, (long)buf, 4, 0, 0, 0) == 4 && equal(buf, "held"));
        return 0;
    }
    if (argc == 2 && equal(argv[1], "inherited")) {
        for (int i = 3; i < 64; i++)
            check(call(NR_fcntl, i, 1, 0, 0, 0, 0) == -9);
    }
    if (argc == 3 && equal(argv[1], "two words")) {
        check(equal(argv[2], ""));
        while (*envp && !equal(*envp, "UK_TEST=value with spaces"))
            envp++;
        check(*envp);
        check(call(NR_write, 2, (long)"err", 3, 0, 0, 0) == 3);
        return 42;
    }
    /* Only the native launcher sets PR_SET_NO_NEW_PRIVS in this VM. */
    long nnp = call(NR_prctl, 39 /* PR_GET_NO_NEW_PRIVS */, 0, 0, 0, 0, 0);
    check(nnp == 0 || nnp == 1);
    const char *mode = nnp ? "native" : "emu";
    int len = nnp ? 6 : 3;
    check(call(NR_write, 1, (long)mode, len, 0, 0, 0) == len);
    return 0;
}

void entry(long *stack)
{
    char **argv = (char **)(stack + 1);
    call(NR_exit, run(*stack, argv, argv + *stack + 1), 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
