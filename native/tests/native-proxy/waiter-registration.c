/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "uk_native.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "waiter-registration.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    int control = open("/proc/unkernel", O_RDWR | O_CLOEXEC);
    CHECK(control >= 0);
    struct ukn_config cfg = {UKN_VERSION, 16, 2, 0};
    int session = ioctl(control, UKN_CREATE, &cfg);
    CHECK(session >= 0 && fcntl(session, F_GETFD) == FD_CLOEXEC);
    /* Deprecated UKN_SET_WAITER ioctl (0x8c) must return ENOTTY now that
     * the module provides an immutable built-in shmem waiter image. */
    unsigned int dummy = 0;
    FAILS(ioctl(session, _IOW('U', 0x8c, __u32), &dummy), ENOTTY);
    /* Non-owner child cannot control session or reuse inherited control FD
     * after dropping privileges. */
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        FAILS(ioctl(session, UKN_STOP), EPERM);
        CHECK(!setuid(65534));
        FAILS(ioctl(control, UKN_CREATE, &cfg), EPERM);
        FAILS(open("/proc/unkernel", O_RDWR | O_CLOEXEC), EACCES);
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
    CHECK(!ioctl(session, UKN_STOP));
    CHECK(!close(session) && !close(control));
    puts("PASS session ownership, built-in waiter deprecation and privilege-drop checks");
}
