/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "exec-lifetime.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _exit(92); \
} } while (0)
#define BAD(call, err) CHECK((call) == -1 && errno == (err))

enum { BLOCK = 72001, LAST = 3 };
static char payload[BLOCK + 1], variable[BLOCK + 8];

static void pattern(char *buf, unsigned seed)
{
    for (int i = 0; i < BLOCK; ++i)
        buf[i] = 'a' + (i * 3 + seed) % 26;
    buf[BLOCK] = 0;
}

int main(int argc, char **argv)
{
    CHECK(argc == 3 || argc == 5);
    int round = atoi(argv[1]), index = atoi(argv[2]);
    CHECK(round >= 0 && round <= LAST && index >= 1 && index <= 8);
    char next[16], pid[32], name[32], old[32], replacement[32];
    snprintf(pid, sizeof(pid), "%d", getpid());
    snprintf(next, sizeof(next), "%d", round + 1);
    snprintf(name, sizeof(name), "log-%d", index);
    snprintf(old, sizeof(old), "old-%d", index);
    snprintf(replacement, sizeof(replacement), "new-%d", index);
    pattern(payload, index);
    strcpy(variable, "PROOF=");
    pattern(variable + 6, 16 + index);
    char *args[] = {"stay", next, argv[2], pid, payload, NULL};
    char *env[] = {variable, NULL};
    if (!round) {
        CHECK(argc == 3);
        CHECK(open(name, O_CREAT | O_EXCL | O_RDWR, 0600) == 3);
        CHECK(open("/etc/ld.so.cache", O_RDONLY) == 4);
    } else {
        CHECK(argc == 5 && !strcmp(argv[0], "stay") && !strcmp(argv[3], pid));
        CHECK(!strcmp(argv[4], payload) && getenv("PROOF") && !strcmp(getenv("PROOF"), variable + 6));
        BAD(fcntl(5, F_GETFD), EBADF);
        BAD(fcntl(6, F_GETFD), EBADF);
        BAD(fcntl(7, F_GETFD), EBADF);
    }
    CHECK(lseek(3, 0, SEEK_CUR) == round && lseek(4, 0, SEEK_CUR) == round);
    char byte = '0' + round;
    CHECK(write(3, &byte, 1) == 1 && read(4, &byte, 1) == 1);
    if (round == LAST) {
        CHECK(!close(3) && !close(4));
        CHECK(write(STDOUT_FILENO, "done\n", 5) == 5);
        return 0;
    }

    CHECK(open(name, O_RDONLY | O_CLOEXEC) == 5);
    CHECK(open("/etc/ld.so.cache", O_RDONLY | O_CLOEXEC) == 6);
    const volatile char *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 5, 0);
    CHECK(m != MAP_FAILED);
    /* The writable image is denied after the Guest has selected it.
     * Check rollback before taking a first fault on the old mapping. */
    BAD(execve("busy", args, env), ETXTBSY);
    CHECK(m[0] == '0' && fcntl(5, F_GETFD) == FD_CLOEXEC && fcntl(6, F_GETFD) == FD_CLOEXEC);
    CHECK(!round || m[round] == '0' + round);
    if (!round) {
        /* Pin the old file, then replace its directory entry with a
         * non-executable. Executing the descriptor must still succeed. */
        CHECK(open(old, O_RDONLY | O_CLOEXEC) == 7);
        CHECK(!rename(replacement, old));
        BAD(execve(old, args, env), EACCES);
        syscall(SYS_execveat, 7, "", args, env, AT_EMPTY_PATH);
    } else {
        execve("stay", args, env);
    }
    CHECK(0);
}
