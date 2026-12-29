// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include "dpdk/tx.h"
#include "dpdk/control.h"
#include <rte_eal.h>
#include <stdlib.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
static struct uk_dpdk_port port;
static struct uk_dpdk_batch batch;
static struct uk_tx tx;
static uint8_t ram[1 << 20] __attribute__((aligned(4096)));
static struct uk_map map = { .rw = 4096, .size = sizeof(ram), .mask = UINT64_MAX,
                             .quota = UINT64_MAX };
static struct rte_mbuf *late[UK_DPDK_BURST];
static unsigned cap, delay;
static uint64_t token;

static void check_chain(const struct rte_mbuf *m, unsigned i)
{
    const struct uk_dpdk_tx *desc = &batch.tx[i];
    CHECK(m->nb_segs == desc->count && m->pkt_len == desc->count * 128);
    for (unsigned j = 0; j < desc->count; ++j) {
        const uint8_t *src = ram + desc->seg[j].gpa;
        CHECK(m && m->data_len == 128);
        const uint8_t *data = rte_pktmbuf_mtod(m, const uint8_t *);
        CHECK((src == data) == !desc->reason);
        CHECK(!memcmp(src, data, m->data_len));
        if (!desc->reason)
            CHECK((uintptr_t)src == rte_mbuf_data_iova(m));
        m = m->next;
    }
    CHECK(!m);
}

static uint16_t submit(void *unused, struct rte_mbuf **pkts, uint16_t n)
{
    (void)unused;
    if (cap < n)
        n = cap;
    unsigned sent = rte_eth_tx_burst(port.id, 0, pkts, n);
    for (unsigned i = 0; i < sent; ++i) {
        struct rte_mbuf *m = NULL;
        CHECK(!rte_ring_dequeue(port.tx[0], (void **)&m));
        check_chain(m, i);
        if (delay) {
            late[i] = rte_pktmbuf_clone(m, port.pool);
            CHECK(late[i]);
        }
        rte_pktmbuf_free(m);
    }
    return sent;
}

static void prepare(unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        struct uk_dpdk_tx *d = &batch.tx[i];
        d->count = i % UK_DPDK_TX_SEGS + 1;
        d->token = ++token;
        d->reason = 0;
        for (unsigned j = 0; j < d->count; ++j) {
            uint64_t addr = 4096 + 2048 * i + 192 * j + 13;
            d->seg[j] = (struct uk_dpdk_packet){ .gpa = addr, .len = 128 };
            memset(ram + addr, (int)(token + j), 128);
        }
    }
}

static void collect(unsigned expected)
{
    uk_tx_reap(&tx, &batch);
    CHECK(batch.completion_count == expected);
    uint32_t seen = 0;
    for (unsigned i = 0; i < expected; ++i) {
        uint64_t k = batch.completed[i] - batch.tx[0].token;
        CHECK(k < expected && !(seen & (1U << k)));
        seen |= 1U << k;
    }
    uk_tx_reap(&tx, &batch);
    CHECK(!batch.completion_count);
}

static unsigned burst(unsigned n)
{
    return uk_tx_submit(&tx, port.pool, ram, &map, &batch, n, submit, NULL);
}

int main(void)
{
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    CHECK(!pthread_mutex_lock(&lock));
    CHECK(uk_control_lock(&lock, 0) == -ETIMEDOUT);
    CHECK(!pthread_mutex_unlock(&lock) && !uk_control_lock(&lock, 1));
    CHECK(!pthread_mutex_unlock(&lock) && !pthread_mutex_destroy(&lock));
    puts("PASS control timeout and retry");
    cpu_set_t control;
    CPU_ZERO(&control);
    CPU_SET(0, &control);
    CHECK(!uk_dpdk_main_start(1, &control, 1));
    CHECK(!uk_dpdk_ring_open(&port, 0, 1, 1));
    map.base = (uintptr_t)ram;
    CHECK(!uk_map_begin(&map, UK_MAP_FULL, 1));
    CHECK(!uk_tx_init(&tx));
    const unsigned caps[] = { 0, 1, 13, UK_DPDK_BURST };
    for (unsigned round = 0; round < 16; ++round) {
        for (delay = 0; delay <= 1; ++delay) {
            for (unsigned k = 0; k < RTE_DIM(caps); ++k) {
                cap = caps[k];
                prepare(UK_DPDK_BURST);
                CHECK(burst(UK_DPDK_BURST) == cap);
                if (delay) {
                    collect(0);
                    if (cap)
                        CHECK(uk_tx_drain(&tx) == -EBUSY);
                    for (unsigned i = cap; i; --i) {
                        check_chain(late[i - 1], i - 1);
                        rte_pktmbuf_free(late[i - 1]);
                    }
                }
                collect(cap);
                CHECK(rte_mempool_full(port.pool));
            }
        }
    }
    puts("PASS TX identity, offsets, 1..8 segments, prefix 0/1/13/32, inline and reverse clones");
    delay = 0;
    for (unsigned i = 0; i < UK_RING_SIZE - 1; ++i) {
        struct rte_mbuf *m = rte_pktmbuf_alloc(port.pool);
        CHECK(m && !rte_ring_enqueue(port.tx[0], m));
    }
    prepare(1);
    CHECK(!burst(1));
    collect(0);
    void *obj;
    while (!rte_ring_dequeue(port.tx[0], &obj))
        rte_pktmbuf_free(obj);
    for (unsigned reason = UK_DPDK_TX_BASELINE; reason < UK_DPDK_TX_REASONS; ++reason) {
        prepare(1);
        batch.tx[0].reason = reason;
        batch.tx[0].token = 0;
        CHECK(burst(1) == 1);
        collect(0);
        CHECK(tx.reasons[reason] == 1);
    }
    delay = 1;
    prepare(1);
    CHECK(burst(1) == 1 && uk_tx_drain(&tx) == -EBUSY);
    rte_pktmbuf_free(late[0]);
    CHECK(!uk_tx_drain(&tx) && tx.retired == 1);
    CHECK(!burst(1) && tx.errors == 1);
    collect(0);
    CHECK(!uk_tx_close(&tx, 0, 0));
    CHECK(!uk_dpdk_ring_close(&port));
    uk_map_detach(&map, 0);
    CHECK(!rte_eal_cleanup());
    puts("PASS TX full ring, fallback, late completion, stale token and cleanup");
    return 0;
}
