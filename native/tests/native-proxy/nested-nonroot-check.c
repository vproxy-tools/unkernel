/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Helper for verifying nested non-root /proc/unkernel auth and dynamic execve growth. */
#define _GNU_SOURCE
#include "uk_native.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "nested-nonroot-check.c:%d: %s (errno=%d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)

static int run_auth_check(uid_t want_uid, gid_t want_gid)
{
    struct stat st;
    CHECK(stat("/proc/unkernel", &st) == 0);
    CHECK(st.st_uid == want_uid);
    CHECK(st.st_gid == want_gid);
    CHECK((st.st_mode & 0777) == 0600);

    /* 1. Unauthorized non-root user (nobody=65534) gets EACCES opening /proc/unkernel. */
    pid_t p1 = fork();
    CHECK(p1 >= 0);
    if (p1 == 0) {
        CHECK(setresgid(65534, 65534, 65534) == 0);
        CHECK(setresuid(65534, 65534, 65534) == 0);
        errno = 0;
        int fd = open("/proc/unkernel", O_RDWR | O_CLOEXEC);
        CHECK(fd == -1 && errno == EACCES);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(p1, &status, 0) == p1 && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* 2. Authorized non-root user can open + UKN_CREATE; dropping to nobody on the
     *    inherited control FD must still fail UKN_CREATE with EPERM. */
    pid_t p2 = fork();
    CHECK(p2 >= 0);
    if (p2 == 0) {
        CHECK(setresgid(want_gid, want_gid, 0) == 0);
        CHECK(setresuid(want_uid, want_uid, 0) == 0);
        int ctrl = open("/proc/unkernel", O_RDWR | O_CLOEXEC);
        CHECK(ctrl >= 0);
        struct ukn_config cfg = { UKN_VERSION, 64, 64, 0 };
        int sess = ioctl(ctrl, UKN_CREATE, &cfg);
        CHECK(sess >= 0);
        CHECK(close(sess) == 0);

        /* Drop permanently to nobody while keeping the open control FD. */
        CHECK(setresuid(0, 0, 0) == 0);
        CHECK(setresgid(65534, 65534, 65534) == 0);
        CHECK(setresuid(65534, 65534, 65534) == 0);
        errno = 0;
        CHECK(ioctl(ctrl, UKN_CREATE, &cfg) == -1 && errno == EPERM);
        CHECK(close(ctrl) == 0);
        _exit(0);
    }
    status = 0;
    CHECK(waitpid(p2, &status, 0) == p2 && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    printf("NESTED_AUTH_OK uid=%u gid=%u\n", (unsigned)want_uid, (unsigned)want_gid);
    return 0;
}

static int run_big_exec(const char *self, size_t total_bytes)
{
    const size_t chunk = 32768;
    size_t nargs = (total_bytes + chunk - 1) / chunk;
    char **argv = calloc(nargs + 4, sizeof(char *));
    CHECK(argv != NULL);
    argv[0] = (char *)self;
    argv[1] = "--exec-big-verify";
    char num[32];
    snprintf(num, sizeof(num), "%zu", nargs);
    argv[2] = num;
    for (size_t i = 0; i < nargs; i++) {
        char *s = malloc(chunk + 1);
        CHECK(s != NULL);
        memset(s, (int)('A' + (i % 26)), chunk);
        s[chunk] = '\0';
        argv[3 + i] = s;
    }
    argv[3 + nargs] = NULL;
    execv(self, argv);
    CHECK(0 && "execv failed");
    return 92;
}

static int verify_big_exec(int argc, char **argv)
{
    CHECK(argc >= 3);
    size_t nargs = (size_t)strtoull(argv[2], NULL, 10);
    CHECK((size_t)(argc - 3) == nargs);
    size_t total = 0;
    for (size_t i = 0; i < nargs; i++) {
        const char *s = argv[3 + i];
        size_t len = strlen(s);
        CHECK(len == 32768);
        char want = (char)('A' + (i % 26));
        CHECK(s[0] == want && s[len / 2] == want && s[len - 1] == want);
        total += len;
    }
    printf("BIG_EXEC_OK args=%zu bytes=%zu\n", nargs, total);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--auth-check") == 0)
        return run_auth_check((uid_t)strtoul(argv[2], NULL, 10),
                              (gid_t)strtoul(argv[3], NULL, 10));
    if (argc == 3 && strcmp(argv[1], "--exec-big") == 0)
        return run_big_exec(argv[0], (size_t)strtoull(argv[2], NULL, 10));
    if (argc >= 3 && strcmp(argv[1], "--exec-big-verify") == 0)
        return verify_big_exec(argc, argv);
    if (argc >= 5 && strcmp(argv[1], "--as-uid") == 0) {
        uid_t u = (uid_t)strtoul(argv[2], NULL, 10);
        gid_t g = (gid_t)strtoul(argv[3], NULL, 10);
        CHECK(setresgid(g, g, g) == 0);
        CHECK(setresuid(u, u, u) == 0);
        execvp(argv[4], argv + 4);
        CHECK(0 && "execvp failed");
    }
    fprintf(stderr, "usage: %s --auth-check UID GID | --exec-big BYTES | --as-uid UID GID CMD...\n",
            argv[0]);
    return 2;
}
