/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "parallel.c:%d: %s (errno %d)\n", __LINE__, #x, errno); \
    _Exit(90); \
} } while (0)

enum { BLOCK = 16384, UDP = 1024, COUNT = 1024 };
struct worker {
    uint64_t start[3], stop[3];
    unsigned char data[BLOCK], reply[BLOCK];
};
static struct worker *all;
static pthread_barrier_t barrier;
static int limit, threads, file, native;

static uint64_t now(void)
{
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void synchronize(void)
{
    int rc = pthread_barrier_wait(&barrier);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void *empty(void *ptr)
{
    return ptr;
}

static void *run(void *ptr)
{
    struct worker *w = ptr;
    int id = w - all;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(addr);
    CHECK(fd >= 0 && !bind(fd, (void *)&addr, size));
    CHECK(!getsockname(fd, (void *)&addr, &size) && !connect(fd, (void *)&addr, size));
    memset(w->reply, 0, BLOCK);
    memset(w->data, id + 1, BLOCK);
    CHECK(send(fd, w->data, UDP, 0) == UDP && recv(fd, w->reply, UDP, 0) == UDP);
    CHECK(!memcmp(w->reply, w->data, UDP));
    synchronize();
    if (!id && native && threads == limit) {
        pthread_t excess;
        CHECK(pthread_create(&excess, NULL, empty, NULL) == EAGAIN);
    }
    /* Work is striped across threads. Each block carries the original
     * worker's tag and its absolute index, including each UDP datagram. */
    for (int stage = 0; stage < 3; stage++) {
        synchronize();
        w->start[stage] = now();
        for (int i = id; i < COUNT; i += threads) {
            memcpy(w->data, &i, sizeof(i));
            if (!stage) {
                CHECK(pwrite(file, w->data, BLOCK, (off_t)i * BLOCK) == BLOCK);
            } else if (stage == 1) {
                CHECK(pread(file, w->reply, BLOCK, (off_t)i * BLOCK) == BLOCK);
                CHECK(!memcmp(w->reply, w->data, BLOCK));
            } else {
                CHECK(send(fd, w->data, UDP, 0) == UDP);
                CHECK(recv(fd, w->reply, UDP, MSG_TRUNC) == UDP);
                CHECK(!memcmp(w->reply, w->data, UDP));
            }
        }
        w->stop[stage] = now();
    }
    CHECK(!close(fd));
    return NULL;
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    limit = atoi(argv[2]);
    CHECK(limit == 16 || limit == 128);
    native = !strcmp(argv[1], "guest");
    if (native) {
        int net = open("/run/netns/worknet", O_RDONLY | O_CLOEXEC);
        CHECK(net >= 0 && !setns(net, CLONE_NEWNET) && !close(net));
    }
    file = open("parallel.data", O_RDWR | O_CREAT | O_EXCL, 0600);
    CHECK(file >= 0 && !ftruncate(file, COUNT * BLOCK));
    pthread_t children[limit];
    all = calloc(limit, sizeof(*all));
    CHECK(all);
    for (threads = 1;; threads = threads * 4 < limit ? threads * 4 : limit) {
        CHECK(!pthread_barrier_init(&barrier, NULL, threads));
        for (int i = 1; i < threads; ++i)
            CHECK(!pthread_create(&children[i], NULL, run, &all[i]));
        run(all);
        for (int i = 1; i < threads; ++i)
            CHECK(!pthread_join(children[i], NULL));
        CHECK(!pthread_barrier_destroy(&barrier));
        printf("%d", threads);
        for (int stage = 0; stage < 3; ++stage) {
            uint64_t start = UINT64_MAX, stop = 0;
            for (int i = 0; i < threads; ++i) {
                if (all[i].start[stage] < start)
                    start = all[i].start[stage];
                if (all[i].stop[stage] > stop)
                    stop = all[i].stop[stage];
            }
            CHECK(stop > start);
            printf(" %llu", (unsigned long long)(stop - start));
        }
        puts("");
        fflush(stdout);
        if (threads == limit)
            break;
    }
    free(all);
    CHECK(!pthread_create(children, NULL, empty, NULL) && !pthread_join(children[0], NULL));
    CHECK(!close(file));
    return 0;
}
