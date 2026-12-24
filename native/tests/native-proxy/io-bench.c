/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Exercise the same loopback and cached file workloads as the Guest probe. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno %d)\n", __FILE__, __LINE__, #x, errno); \
    return 1; \
} } while (0)

static int mounted;

static int kw_new_hostnet(void)
{
    if (!mounted)
        return 0;
    int fd = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && !setns(fd, CLONE_NEWNET) && !close(fd));
    return 0;
}

static int path_join(char *path, const char *dir, const char *name)
{
    int n = snprintf(path, PATH_MAX, "%s/%s", dir, name);
    return n < 0 || n >= PATH_MAX;
}

/* Only the application measures time. No external CPU accounting barrier. */
static int barrier(const char *name)
{
    (void)name;
    return 0;
}

#include "../../../guest/src/test/kwfile_perf.h"

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    mounted = !strcmp(argv[1], "mounted");
    CHECK(mounted || !strcmp(argv[1], "direct"));
    int net = !strcmp(argv[2], "bench-tcp") || !strcmp(argv[2], "bench-udp");
    return perf_probe(argv[2], net ? NULL : ".");
}
