/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/sched.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "exec-shared.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

#ifdef EMU_IMAGE
int main(void)
{
    return 72;
}
#else

static pthread_barrier_t barrier;

static void sync_pair(void)
{
    int rc = pthread_barrier_wait(&barrier);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void *sleeper(void *unused)
{
    (void)unused;
    sync_pair();
    sync_pair();
    return NULL;
}

int main(int argc, char **argv)
{
    CHECK(argc == 3 || (argc == 4 && !strcmp(argv[3], "guest")));
    int guest = argc == 4;
    int data = open("data", O_RDONLY);
    int lib = open(LIBM, O_RDONLY | O_CLOEXEC);
    CHECK(data >= 3 && lib >= 3);
    if (guest) {
        /* Process clone with shared VM/files/fs/sighand is rejected. */
        FAILS(syscall(SYS_clone, CLONE_FILES | SIGCHLD, NULL, NULL, NULL, NULL), EOPNOTSUPP);
        FAILS(syscall(SYS_clone, CLONE_FS | SIGCHLD, NULL, NULL, NULL, NULL), EOPNOTSUPP);
        FAILS(syscall(SYS_clone, CLONE_VM | SIGCHLD, NULL, NULL, NULL, NULL), EOPNOTSUPP);
        FAILS(syscall(SYS_clone, CLONE_SIGHAND | CLONE_VM | SIGCHLD, NULL, NULL, NULL, NULL),
              EOPNOTSUPP);

        /* Multi-threaded execve (Native or EMU) is rejected without killing siblings. */
        CHECK(!pthread_barrier_init(&barrier, NULL, 2));
        pthread_t thread;
        CHECK(!pthread_create(&thread, NULL, sleeper, NULL));
        sync_pair();
        char target[PATH_MAX];
        char *args[] = {"shared", NULL};
        char *env[] = {NULL};
        CHECK(snprintf(target, sizeof(target), "%s/target", argv[1]) < (int)sizeof(target));
        FAILS(execve(target, args, env), EOPNOTSUPP);
        CHECK(snprintf(target, sizeof(target), "%s/target", argv[2]) < (int)sizeof(target));
        FAILS(execve(target, args, env), EOPNOTSUPP);
        /* Shared FD table remains completely intact. */
        char buf[4];
        CHECK(pread(data, buf, 4, 0) == 4 && !memcmp(buf, "abcd", 4));
        CHECK(pread(lib, buf, 4, 0) == 4 && !memcmp(buf, "\177ELF", 4));
        sync_pair();
        CHECK(!pthread_join(thread, NULL) && !pthread_barrier_destroy(&barrier));
    }
    CHECK(!close(lib) && !close(data));
    puts("PASS-SHARED-REJECTED");
    return 0;
}
#endif
