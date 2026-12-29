// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include "dpdk/dpdk.h"
#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>
#include <rte_dev.h>
#include <rte_eal.h>
#include <rte_lcore.h>
#include <rte_version.h>

enum { FRAMES = 100000, BURST = 32 };
static struct uk_dpdk_port port;
static cpu_set_t management;
static unsigned queues, cpus[2];
static uint64_t expected;
static unsigned seconds;
static pthread_barrier_t gate, online;
static atomic_bool stop;
static pid_t tids[2];
static unsigned lcores[2];

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); exit(1); \
} } while (0)

static unsigned length(unsigned seq)
{
    static const unsigned sizes[] = {60, 64, 128, 512, 1024, 1514};
    return sizes[seq % RTE_DIM(sizes)];
}

static void fill(uint8_t *data, unsigned q, unsigned seq)
{
    unsigned n = length(seq);
    memset(data, (uint8_t)(seq * 31 + q), n);
    memcpy(data, "\x02\0\0\0\0\1\x02\0\0\0\0\2\x88\xb5", 14);
    data[14] = q;
    memcpy(data + 15, &seq, sizeof(seq));
}

static int reject_external(unsigned id, void *arg)
{
    (void)arg;
    return id != rte_get_main_lcore();
}

static void *reject_worker(void *arg)
{
    (void)arg;
    CHECK(uk_dpdk_worker_start(cpus[1]) == -ENOMEM);
    CHECK(rte_lcore_id() == LCORE_ID_ANY);
    return NULL;
}

static void *poll_queue(void *arg)
{
    unsigned q = (uintptr_t)arg;
    int ret;
    if (!q) {
        ret = uk_dpdk_main_start(cpus[0], &management, queues);
        if (ret)
            fprintf(stderr, "EAL init failed: %s\n", strerror(-ret));
        CHECK(!ret);
        CHECK(uk_dpdk_main_start(cpus[0], &management, queues) == -EALREADY);
        CHECK(uk_dpdk_ring_open(&port, 0, 0, 1) == -EINVAL);
        CHECK(uk_dpdk_ring_open(&port, 0, 1, UK_RING_QUEUES + 1) == -EINVAL);
        CHECK(rte_eal_hotplug_add("vdev", "net_uk_missing", NULL) < 0);
        CHECK(!rte_eth_dev_count_avail());
        puts("PASS rejected duplicate EAL, illegal queue count and missing PMD");
        if (queues == 2) {
            void *cb = rte_lcore_callback_register("reject", reject_external, NULL, NULL);
            CHECK(cb);
            pthread_t thread;
            CHECK(!pthread_create(&thread, NULL, reject_worker, NULL));
            CHECK(!pthread_join(thread, NULL));
            rte_lcore_callback_unregister(cb);
            CHECK(rte_lcore_count() == 1);
            puts("PASS external lcore registration failure and rollback");
        }
        ret = uk_dpdk_ring_open(&port, 0, queues, queues);
        if (ret)
            fprintf(stderr, "net_ring setup failed: %s\n", strerror(-ret));
        CHECK(!ret && rte_eth_dev_count_avail() == 1);
        pthread_barrier_wait(&gate);
    } else {
        CHECK(!uk_dpdk_worker_start(cpus[q]));
    }
    tids[q] = gettid();
    lcores[q] = rte_lcore_id();
    CHECK(lcores[q] != LCORE_ID_ANY && (!q == (lcores[q] == rte_get_main_lcore())));
    struct rte_mbuf *batch[BURST];
    CHECK(!rte_eth_rx_burst(port.id, q, batch, BURST));
    pthread_barrier_wait(&online);

    uint64_t count = 0;
    while (!atomic_load_explicit(&stop, memory_order_acquire)) {
        uint16_t n = rte_eth_rx_burst(port.id, q, batch, BURST);
        if (!n)
            continue;
        CHECK(sched_getcpu() == (int)cpus[q] && rte_lcore_id() == lcores[q]);
        CHECK(rte_eth_tx_burst(port.id, q, batch, n) == n);
        count += n;
    }
    CHECK(count == expected);
    if (q) {
        rte_thread_unregister();
        CHECK(rte_lcore_id() == LCORE_ID_ANY);
    } else {
        pthread_barrier_wait(&gate);
        CHECK(rte_lcore_count() == 1);
        CHECK(rte_mempool_full(port.pool));
        CHECK(!uk_dpdk_ring_close(&port));
        CHECK(!rte_eth_dev_count_avail());
        CHECK(!rte_eal_cleanup());
    }
    return NULL;
}

static void check_threads(void)
{
    DIR *tasks = opendir("/proc/self/task");
    CHECK(tasks);
    struct dirent *entry;
    unsigned workers = 0, controls = 0;
    while ((entry = readdir(tasks))) {
        pid_t tid = atoi(entry->d_name);
        if (!tid || tid == gettid())
            continue;
        cpu_set_t mask;
        CHECK(!sched_getaffinity(tid, sizeof(mask), &mask));
        unsigned q;
        for (q = 0; q < queues && tids[q] != tid; ++q) {}
        if (q == queues) {
            CHECK(CPU_EQUAL(&management, &mask));
            printf("EAL control tid=%d cpus=", tid);
            for (int i = 0; i < CPU_SETSIZE; ++i)
                if (CPU_ISSET(i, &mask))
                    printf("%d ", i);
            puts("");
            ++controls;
        } else {
            CHECK(CPU_COUNT(&mask) == 1 && CPU_ISSET(cpus[q], &mask));
            printf("queue=%u tid=%d cpu=%u lcore=%u role=%s\n", q, tid, cpus[q],
                   lcores[q], q ? "registered" : "main");
            ++workers;
        }
    }
    closedir(tasks);
    CHECK(controls && workers == queues && rte_lcore_count() == queues);
    CHECK(queues == 1 || lcores[0] != lcores[1]);
}

static void exchange(void)
{
    unsigned sent[2] = {0}, received[2] = {0};
    unsigned remaining = FRAMES * queues;
    while (remaining) {
        for (unsigned q = 0; q < queues; ++q) {
            // First send a lone frame, then bursts. Bound pending frames
            // below TX capacity even if the peer is descheduled.
            unsigned limit = received[q] ? BURST : 1;
            for (unsigned i = 0; i < limit && sent[q] < FRAMES &&
                 sent[q] - received[q] < (received[q] ? 512U : 1U); ++i) {
                struct rte_mbuf *m = rte_pktmbuf_alloc(port.pool);
                CHECK(m);
                void *data = rte_pktmbuf_append(m, length(sent[q]));
                CHECK(data);
                fill(data, q, sent[q]);
                CHECK(!rte_ring_enqueue(port.rx[q], m));
                ++sent[q];
            }
            void *objs[BURST];
            unsigned n = rte_ring_dequeue_burst(port.tx[q], objs, BURST, NULL);
            for (unsigned i = 0; i < n; ++i) {
                struct rte_mbuf *m = objs[i];
                unsigned seq = received[q]++;
                uint8_t expected[1514];
                fill(expected, q, seq);
                if (seq >= sent[q] || m->nb_segs != 1 || m->pkt_len != length(seq) ||
                    m->data_len != m->pkt_len ||
                    memcmp(expected, rte_pktmbuf_mtod(m, void *), length(seq))) {
                    fprintf(stderr, "FAIL port=%u q=%u seq=%u len=%u\n", port.id, q, seq, m->pkt_len);
                    exit(1);
                }
                rte_pktmbuf_free(m);
                --remaining;
            }
        }
    }
    for (unsigned q = 0; q < queues; ++q) {
        CHECK(received[q] == FRAMES && rte_ring_empty(port.rx[q]) && rte_ring_empty(port.tx[q]));
        if (!seconds)
            printf("PASS net_ring q=%u sent=%u verified=%u\n", q, sent[q], received[q]);
    }
    expected += FRAMES;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

int main(int argc, char **argv)
{
    setbuf(stdout, NULL);
    CHECK(argc == 3 || argc == 4);
    queues = argc - 2;
    cpu_set_t allowed;
    CHECK(!sched_getaffinity(0, sizeof(allowed), &allowed));
    unsigned n = atoi(argv[1]);
    CHECK(n && n <= CPU_SETSIZE);
    CPU_ZERO(&management);
    for (unsigned i = 0; i < n; ++i) {
        CHECK(CPU_ISSET(i, &allowed));
        CPU_SET(i, &management);
    }
    for (unsigned q = 0; q < queues; ++q) {
        cpus[q] = atoi(argv[q + 2]);
        CHECK(cpus[q] && cpus[q] < n && CPU_ISSET(cpus[q], &management));
        CPU_CLR(cpus[q], &management);
    }
    CHECK(!sched_setaffinity(0, sizeof(management), &management));
    printf("%s queues=%u dma=software/no-dma\n", rte_version(), queues);
    pthread_t thread[2];
    CHECK(!pthread_barrier_init(&gate, NULL, 2));
    CHECK(!pthread_barrier_init(&online, NULL, queues + 1));
    CHECK(!pthread_create(&thread[0], NULL, poll_queue, NULL));
    pthread_barrier_wait(&gate);
    if (queues == 2)
        CHECK(!pthread_create(&thread[1], NULL, poll_queue, (void *)1));
    pthread_barrier_wait(&online);
    check_threads();
    const char *duration = getenv("UK_DP_PEER_SECONDS");
    if (duration)
        seconds = atoi(duration);
    exchange();
    if (seconds) {
        for (unsigned round = 0; round < 3; ++round) {
            uint64_t initial = expected, begin = now_ns(), elapsed;
            do {
                exchange();
                elapsed = now_ns() - begin;
            } while (elapsed < seconds * 1000000000ULL);
            uint64_t frames = (expected - initial) * queues;
            printf("PEER round=%u packets=%lu ns=%lu pps=%lu\n", round, frames,
                   elapsed, (uint64_t)(frames * 1e9 / elapsed));
        }
    }
    atomic_store_explicit(&stop, true, memory_order_release);
    if (queues == 2)
        CHECK(!pthread_join(thread[1], NULL));
    pthread_barrier_wait(&gate);
    CHECK(!pthread_join(thread[0], NULL));
    pthread_barrier_destroy(&gate);
    pthread_barrier_destroy(&online);
    puts("PASS pool full, port removed and EAL stopped");
    return 0;
}
