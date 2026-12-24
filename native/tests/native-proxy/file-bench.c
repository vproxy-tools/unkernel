/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { perror(#expr); _Exit(91); } } while (0)
enum { SIZE = 65536, BLOCKS = 128, CALLS = 1000, REPS = 5 };
static unsigned char data[SIZE], copy[SIZE];

static uint64_t now(void)
{
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static void transfer(int fd, int writing)
{
    ssize_t n;
    for (int i = 0; i < BLOCKS; i++) {
        if (writing)
            n = pwrite(fd, data, SIZE, (off_t)i * SIZE);
        else
            n = pread(fd, copy, SIZE, (off_t)i * SIZE);
        CHECK(n == SIZE);
    }
}

int main(int argc, char **argv)
{
    char cwd[4096], expected[4096];
    CHECK(argc == 2 && getcwd(expected, sizeof(expected)));
    size_t len = strlen(expected) + 1;
    int fd = open(argv[1], O_RDWR | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0);
    for (int i = 0; i < SIZE; i++)
        data[i] = (unsigned char)(i + i / 256);
    transfer(fd, 1);
    transfer(fd, 0);
    CHECK(!memcmp(copy, data, SIZE));
    for (int r = 0; r < REPS; r++) {
        uint64_t t0 = now();
        for (int i = 0; i < CALLS; i++)
            CHECK(syscall(SYS_getcwd, cwd, sizeof(cwd)) == (long)len);
        uint64_t t1 = now();
        CHECK(!memcmp(cwd, expected, len));
        uint64_t t2 = now();
        transfer(fd, 1);
        uint64_t t3 = now();
        transfer(fd, 0);
        uint64_t t4 = now();
        CHECK(!memcmp(copy, data, SIZE));
        printf("%llu %llu %llu\n", (unsigned long long)(t1 - t0),
               (unsigned long long)(t3 - t2), (unsigned long long)(t4 - t3));
    }
    CHECK(!close(fd));
    return 0;
}
