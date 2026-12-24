/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "map-lifetime.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    _Exit(91); \
} } while (0)

/* A single munmap retires more independent references than fit in the
 * module and runtime event queues. The emulated parent checks retirement
 * while this process is alive, before the final group cleanup can run. */
enum { PAGE = 4096, COUNT = 129 };

static void checkpoint(char value)
{
    char reply;
    CHECK(write(1, &value, 1) == 1);
    CHECK(read(0, &reply, 1) == 1 && reply == value);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && sysconf(_SC_PAGESIZE) == PAGE);
    int fd = open("/data/pages", O_RDONLY);
    CHECK(fd >= 0);
    CHECK(mmap(NULL, PAGE, PROT_EXEC, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == EPERM);
    char *p = mmap(NULL, COUNT * PAGE, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    CHECK(p != MAP_FAILED);
    for (int i = 0; i < COUNT; i++) {
        char *at = p + i * PAGE;
        CHECK(mmap(at, PAGE, PROT_READ, MAP_FIXED | MAP_PRIVATE, fd, i * PAGE) == at);
    }
    CHECK(!close(fd));
    CHECK(mprotect(p, PAGE, PROT_READ | PROT_EXEC) == -1 && errno == EACCES);
    CHECK(*p == argv[1][0]);
    checkpoint('a');
    for (int i = COUNT - 1; i >= 0; i--) {
        CHECK(p[i * PAGE] == argv[1][0]);
        CHECK((unsigned char)p[i * PAGE + 1] == i);
    }
    CHECK(!munmap(p, COUNT * PAGE));
    checkpoint('b');
    return 0;
}
