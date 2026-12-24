/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Stress test for dynamic native task slot & queue scaling at high thread counts. */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "high-threads.c:%d: %s (errno=%d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)

static pthread_barrier_t g_bar;
static int g_pipe_w;

static void *worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    /* Wait until every thread is live simultaneously so all slots are occupied. */
    int rc = pthread_barrier_wait(&g_bar);
    CHECK(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
    /* Each thread performs a proxied syscall (1-byte pipe write) concurrently. */
    unsigned char b = (unsigned char)(id & 0xff);
    CHECK(write(g_pipe_w, &b, 1) == 1);
    return NULL;
}

int main(int argc, char **argv)
{
    int count = argc >= 2 ? atoi(argv[1]) : 300;
    CHECK(count > 0 && count <= 8192);

    int p[2];
    CHECK(pipe(p) == 0);
    g_pipe_w = p[1];

    pthread_t *threads = calloc((size_t)count, sizeof(*threads));
    CHECK(threads != NULL);
    CHECK(pthread_barrier_init(&g_bar, NULL, (unsigned)count + 1) == 0);

    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0);
    size_t stack_size = 256 * 1024;
#ifdef PTHREAD_STACK_MIN
    if (stack_size < (size_t)PTHREAD_STACK_MIN)
        stack_size = (size_t)PTHREAD_STACK_MIN;
#endif
    CHECK(pthread_attr_setstacksize(&attr, stack_size) == 0);

    for (int i = 0; i < count; i++)
        CHECK(pthread_create(&threads[i], &attr, worker, (void *)(intptr_t)i) == 0);

    /* Release all threads simultaneously. */
    int rc = pthread_barrier_wait(&g_bar);
    CHECK(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);

    int got = 0;
    unsigned char buf[256];
    while (got < count) {
        ssize_t n = read(p[0], buf, sizeof(buf));
        CHECK(n > 0);
        got += (int)n;
    }

    for (int i = 0; i < count; i++)
        CHECK(pthread_join(threads[i], NULL) == 0);

    pthread_attr_destroy(&attr);
    pthread_barrier_destroy(&g_bar);
    free(threads);
    close(p[0]);
    close(p[1]);
    printf("HIGH_THREADS_OK count=%d\n", count);
    return 0;
}
