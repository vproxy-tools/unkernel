// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static unsigned apps, all;

static int verify(void)
{
    unsigned long mask = 0, request = all;
    /* Native-only passes zero to inspect inherited host affinity. */
    if ((request && sched_setaffinity(0, sizeof(request), (void *)&request)) ||
        sched_getaffinity(0, sizeof(mask), (void *)&mask) || mask != apps)
        return 1;
    int cpu = sched_getcpu();
    if (cpu < 0 || cpu > 15 || !(apps & (1U << cpu)))
        return 2;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return 3;
    return close(fd) != 0;
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return 1;
    apps = atoi(argv[1]);
    all = atoi(argv[2]);
    unsigned seconds = atoi(argv[3]);
    if (!seconds)
        return verify();
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    unsigned loops = 0;
    do {
        if (verify())
            return 4;
        pid_t pid = fork();
        if (pid == 0) {
            execl(argv[0], argv[0], argv[1], argv[2], "0", NULL);
            _exit(5);
        }
        int status;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || status)
            return 6;
        ++loops;
        usleep(20000);
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while (now.tv_sec - start.tv_sec < seconds ||
             (now.tv_sec - start.tv_sec == seconds && now.tv_nsec < start.tv_nsec));
    printf("PASS guest fork exec socket affinity mask=%#x loops=%u\n", apps, loops);
    return 0;
}
