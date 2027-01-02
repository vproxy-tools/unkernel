// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include "plugin.h"
#include <rte_eal.h>
#include <rte_lcore.h>
#include "dpdk.h"
#include "rx.h"
#include "tx.h"
#include "control.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>

struct traffic {
    /* RX, TX and the software peer can all run on different CPUs. */
    _Alignas(64) uint64_t polls;
    uint64_t rx;
    _Alignas(64) uint64_t tx_polls;
    uint64_t tx, rejected;
    _Alignas(64) uint64_t peer_rx;
    uint64_t peer_tx, peer_drop;
};

struct uk_dpdk_fabric {
    struct uk_dpdk_port port[2];
    struct uk_map map;
    struct uk_rx rx[2][16];
    struct uk_tx tx[2][16];
    struct traffic counters[2][16];
    atomic_uint generation[2];
    unsigned count, changes[2], resets[2];
    unsigned rx_owner[2][16], tx_owner[2][16], nrx[2], ntx[2];
    pthread_t peer;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    bool stopping, running;
};

static void flush_ring(struct rte_ring *ring)
{
    void *obj;
    while (!rte_ring_dequeue(ring, &obj))
        rte_pktmbuf_free(obj);
}

#ifdef UK_IPVS_RING_TEST
#include "../tests/ipvs/ring-peer.h"
#else
/* The software wire loops one port back or connects the two endpoints.
 * This management thread is the only TX consumer and RX producer. */
static unsigned transfer(struct uk_dpdk_fabric *f, unsigned port, unsigned q)
{
    unsigned dst = f->count == 1 ? port : port ^ 1;
    struct uk_dpdk_port *p = &f->port[dst];
    unsigned dest_queue = q % f->nrx[dst];
    struct traffic *c = &f->counters[port][q];
    void *packets[UK_DPDK_BURST];
    unsigned n = rte_ring_dequeue_burst(f->port[port].tx[q], packets, UK_DPDK_BURST, NULL);
    c->peer_rx += n;
    for (unsigned i = 0; i < n; i++) {
        struct rte_mbuf *tx = packets[i];
        struct rte_mbuf *rx = atomic_load(&f->generation[dst]) ?
                              uk_rx_alloc(&f->rx[dst][dest_queue], p->pool) : NULL;
        if (rx) {
            void *data = rte_pktmbuf_append(rx, tx->pkt_len);
            const void *src = data ? rte_pktmbuf_read(tx, 0, tx->pkt_len, data) : NULL;
            if (src && src != data)
                memcpy(data, src, tx->pkt_len);
            if (src && !rte_ring_enqueue(p->rx[dest_queue], rx)) {
                c->peer_tx++;
            } else {
                rte_pktmbuf_free(rx);
                c->peer_drop++;
            }
        } else {
            c->peer_drop++;
        }
        rte_pktmbuf_free(tx);
    }
    return n;
}

static void *peer_loop(void *arg)
{
    struct uk_dpdk_fabric *f = arg;
    pthread_setname_np(pthread_self(), "uk-ring-peer");
    pthread_mutex_lock(&f->lock);
    while (!f->stopping) {
        unsigned work = 0, up = 0;
        for (unsigned i = 0; i < f->count; i++) {
            if (!atomic_load(&f->generation[i]))
                continue;
            ++up;
            for (unsigned q = 0; q < f->ntx[i]; q++)
                work += transfer(f, i, q);
        }
        if (!up) {
            pthread_cond_wait(&f->changed, &f->lock);
        } else {
            pthread_mutex_unlock(&f->lock);
            if (!work)
                usleep(50);
            pthread_mutex_lock(&f->lock);
        }
    }
    pthread_mutex_unlock(&f->lock);
    return NULL;
}

#endif

static int uk_dpdk_stop_ports(struct uk_dpdk_fabric *f)
{
    if (!f)
        return 0;
    if (f->running) {
        pthread_mutex_lock(&f->lock);
        f->stopping = true;
        pthread_cond_signal(&f->changed);
        pthread_mutex_unlock(&f->lock);
        pthread_join(f->peer, NULL);
        f->running = false;
    }
    while (f->count) {
        unsigned i = f->count - 1;
        int ret = uk_dpdk_ring_close(&f->port[i]);
        if (ret) {
            fprintf(stderr, "DPDK port=%u unable to drain PMD status=%d\n", i, ret);
            return ret;
        }
        fprintf(stderr, "DPDK control port=%u changes=%u resets=%u\n",
                i, f->changes[i], f->resets[i]);
        for (unsigned q = 0; q < RTE_MAX(f->port[i].nrx, f->port[i].ntx); q++) {
            int tx_ret = q < f->port[i].ntx ? uk_tx_close(&f->tx[i][q], i, q) : 0;
            if (tx_ret)
                ret = tx_ret;
            int rx_ret = q < f->port[i].nrx ? uk_rx_close(&f->rx[i][q], i, q) : 0;
            if (rx_ret)
                ret = rx_ret;
            struct traffic *c = &f->counters[i][q];
            fprintf(stderr, "DPDK port=%u queue=%u polls=%lu rx=%lu tx=%lu rejected=%lu "
                    "peer_rx=%lu peer_tx=%lu peer_drop=%lu close=%d rx_copy=%lu tx_polls=%lu\n",
                    i, q, c->polls, c->rx, c->tx, c->rejected, c->peer_rx,
                    c->peer_tx, c->peer_drop, ret, c->rx - f->rx[i][q].delivered, c->tx_polls);
        }
        if (ret)
            return ret;
        --f->count;
    }
    for (unsigned i = 0; i < 2; ++i)
        uk_map_detach(&f->map, i);
    fprintf(stderr, "DPDK map registered=%u removed=%u remaining=%lu\n",
            f->map.mapped, f->map.unmapped, f->map.bytes);
    pthread_cond_destroy(&f->changed);
    pthread_mutex_destroy(&f->lock);
    free(f);
    return 0;
}

static int uk_dpdk_start_ports(struct uk_dpdk_fabric **out, const uk_dpdk_config_t *config,
                               const cpu_set_t *management, uint8_t *base, uint64_t rw, uint64_t size)
{
    struct uk_dpdk_fabric *f = aligned_alloc(64, sizeof(*f));
    if (!f)
        return -ENOMEM;
    memset(f, 0, sizeof(*f));
    pthread_mutex_init(&f->lock, NULL);
    pthread_cond_init(&f->changed, NULL);
    f->map.base = (uintptr_t)base;
    f->map.rw = rw;
    f->map.size = size;
    f->map.mask = f->map.quota = UINT64_MAX;
    int ret = uk_map_begin(&f->map, config->dma, config->ports);
    fprintf(stderr, "DPDK dma=software/no-dma model=%s mapped=%lu fallback=%d status=%d\n",
            f->map.mode == UK_MAP_FULL ? "full" : "pool", f->map.bytes, f->map.fallback, ret);
    if (ret)
        goto fail;
    while (f->count < config->ports) {
        unsigned i = f->count;
        for (unsigned cpu = 0; cpu < RTE_DIM(config->host_cpu); ++cpu) {
            if (config->rx_workers[i] & (1ULL << cpu))
                f->rx_owner[i][f->nrx[i]++] = cpu;
            if (config->tx_workers[i] & (1ULL << cpu))
                f->tx_owner[i][f->ntx[i]++] = cpu;
        }
        ret = uk_dpdk_ring_open(&f->port[i], i, f->nrx[i], f->ntx[i]);
        if (ret)
            goto fail;
        ++f->count;
        for (unsigned q = 0; q < f->ntx[i]; ++q) {
            ret = uk_tx_init(&f->tx[i][q]);
            if (ret)
                goto fail;
        }
        fprintf(stderr, "DPDK port=%u driver=net_ring rx=%u tx=%u dma=software/no-dma\n",
                i, f->nrx[i], f->ntx[i]);
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    ret = -pthread_attr_setaffinity_np(&attr, sizeof(*management), management);
    if (!ret)
        ret = -pthread_create(&f->peer, &attr, peer_loop, f);
    pthread_attr_destroy(&attr);
    if (ret)
        goto fail;
    f->running = true;
    *out = f;
    return 0;
fail:
    if (uk_dpdk_stop_ports(f))
        *out = f;
    return ret;
}

/* The ring PMD has no DMA engine. A software reset stops and restarts
 * the ethdev with its reserved rings, keeping persistent RX pins intact. */
static int reconfigure(struct uk_dpdk_fabric *f, unsigned i, uint64_t op, uint64_t arg)
{
    struct uk_dpdk_port *p = &f->port[i];
    int ret = uk_control_lock(&f->lock, 2);
    if (ret)
        return ret;
    if (atomic_load(&f->generation[i])) {
        ret = -EBUSY;
    } else if (op == UK_DPDK_CHANNELS) {
        unsigned rx = arg & 0xffff, tx = arg >> 16;
        if (arg > UINT32_MAX || !rx || !tx || rx > p->nrx || tx > p->ntx)
            ret = -EINVAL;
        else {
            f->nrx[i] = rx;
            f->ntx[i] = tx;
            f->changes[i]++;
        }
    } else if (!p->started || !(ret = rte_eth_dev_stop(p->id))) {
        p->started = false;
        ret = rte_eth_dev_start(p->id);
        if (!ret) {
            p->started = true;
            f->resets[i]++;
        }
    }
    pthread_mutex_unlock(&f->lock);
    return ret;
}

static int link_change(struct uk_dpdk_fabric *f, unsigned i, bool up, uint32_t generation)
{
    int ret = uk_control_lock(&f->lock, 2);
    if (ret)
        return ret;
    uint32_t active = atomic_load(&f->generation[i]);
    if (!generation || (up ? active != 0 : active != generation)) {
        ret = -ESTALE;
    } else if (up && !f->port[i].started) {
        ret = -ENETDOWN;
    } else if (up) {
        atomic_store(&f->generation[i], generation);
        pthread_cond_signal(&f->changed);
        if (f->map.mode == UK_MAP_POOL)
            ret = UK_DPDK_POOL_ONLY;
    } else {
        /* The guest disables NAPI before DOWN. Exclude the peer while
         * discarding the last frames of the retired generation. */
        atomic_store(&f->generation[i], 0);
        for (unsigned q = 0; q < f->port[i].nrx; q++)
            flush_ring(f->port[i].rx[q]);
        for (unsigned q = 0; q < f->port[i].ntx; q++) {
            flush_ring(f->port[i].tx[q]);
            if (uk_tx_drain(&f->tx[i][q]))
                ret = -EBUSY;
        }
    }
    pthread_mutex_unlock(&f->lock);
    return ret;
}

struct tx_target {
    uint16_t id, q;
};

static uint16_t send_burst(void *opaque, struct rte_mbuf **frames, uint16_t count)
{
    struct tx_target *target = opaque;
    return rte_eth_tx_burst(target->id, target->q, frames, count);
}

static bool valid_range(const struct uk_map *map, uint64_t gpa, uint64_t len)
{
    return gpa >= map->rw && gpa <= map->size && len <= map->size - gpa;
}

static unsigned receive(struct uk_dpdk_port *p, struct uk_rx *r, unsigned q, const struct uk_map *map,
                        struct uk_dpdk_batch *b, unsigned budget)
{
    struct rte_mbuf *frames[UK_DPDK_BURST];
    unsigned n = rte_eth_rx_burst(p->id, q, frames, budget);
    for (unsigned k = 0; k < n; ++k) {
        struct rte_mbuf *m = frames[k];
        if (r->pool) {
            if (uk_rx_deliver(r, m, &b->rx[k])) {
                b->rx[k] = (struct uk_dpdk_packet){0};
                rte_pktmbuf_free(m);
            }
            continue;
        }
        uint64_t gpa = b->rx[k].gpa;
        uint32_t len = m->pkt_len;
        b->rx[k].len = 0;
        if (m->nb_segs == 1 && len == m->data_len && len <= UK_DPDK_FRAME &&
            valid_range(map, gpa, len)) {
            memcpy((uint8_t *)map->base + gpa, rte_pktmbuf_mtod(m, void *), len);
            b->rx[k].len = len;
        }
        rte_pktmbuf_free(m);
    }
    return n;
}

static int64_t uk_dpdk_exchange(struct uk_dpdk_fabric *f, unsigned cpu,
                                uint64_t op, uint64_t i, uint64_t arg)
{
    if (i >= f->count)
        return -ENODEV;
    if (op == UK_DPDK_CHANNELS || op == UK_DPDK_RESET)
        return reconfigure(f, i, op, arg);
    if ((op == UK_DPDK_UP || op == UK_DPDK_DOWN) && arg <= UINT32_MAX)
        return link_change(f, i, op == UK_DPDK_UP, arg);
    uint8_t *base = (uint8_t *)f->map.base;
    if ((op != UK_DPDK_POLL && op != UK_DPDK_POOL && op != UK_DPDK_TX) || (arg & 7) ||
        !valid_range(&f->map, arg, sizeof(struct uk_dpdk_batch)))
        return -EINVAL;
    struct uk_dpdk_batch *b = (void *)(base + arg);
    unsigned q = b->queue, count = b->tx_count, budget = b->rx_budget;
    if (q >= (op == UK_DPDK_TX ? f->ntx[i] : f->nrx[i]))
        return -EINVAL;
    struct uk_rx *r = &f->rx[i][q];
    if (op == UK_DPDK_POOL) {
        uint64_t gpa = b->pool_gpa;
        if (atomic_load(&f->generation[i]) || !valid_range(&f->map, gpa, UK_RX_BYTES))
            return -EINVAL;
        for (unsigned j = 0; j < f->count; ++j)
            for (unsigned k = 0; k < f->port[j].nrx; ++k) {
                struct uk_rx *other = &f->rx[j][k];
                if (other->pool && gpa < other->gpa + UK_RX_BYTES &&
                    other->gpa < gpa + UK_RX_BYTES)
                    return -EEXIST;
            }
        return uk_rx_open(r, &f->map, base, gpa, i, q);
    }
    uint32_t generation = atomic_load_explicit(&f->generation[i], memory_order_acquire);
    if (!generation || generation != b->generation)
        return -ESTALE;
    struct traffic *c = &f->counters[i][q];
    if (op == UK_DPDK_TX) {
        if (f->tx_owner[i][q] != cpu || count > UK_DPDK_BURST || budget)
            return -EINVAL;
        struct tx_target dst = { f->port[i].id, q };
        struct uk_tx *tx = &f->tx[i][q];
        unsigned sent = count ? uk_tx_submit(tx, f->port[i].pool, base, &f->map,
                                             b, count, send_burst, &dst) : 0;
        uk_tx_reap(tx, b);
        c->tx_polls++;
        c->tx += sent;
        c->rejected += count - sent;
        b->sent = sent;
        return 0;
    }
    if (f->rx_owner[i][q] != cpu || budget > UK_DPDK_BURST || count)
        return -EINVAL;
    if (r->gpa != b->pool_gpa || uk_rx_recycle(r, b))
        return -ESTALE;
    unsigned received = budget ? receive(&f->port[i], r, q, &f->map, b, budget) : 0;
    c->polls++;
    c->rx += received;
    b->received = received;
    return 0;
}

const struct uk_dpdk_ops *uk_dpdk_plugin_init(void)
{
    static const struct uk_dpdk_ops ops = {
        .version = UK_DPDK_PLUGIN_ABI,
        .size = sizeof(ops),
        .public_abi = UK_PUBLIC_ABI_VERSION,
        .runtime_abi = UK_RUNTIME_ABI_VERSION,
        .main_start = uk_dpdk_main_start,
        .worker_start = uk_dpdk_worker_start,
        .lcore_id = rte_lcore_id,
        .worker_stop = rte_thread_unregister,
        .cleanup = rte_eal_cleanup,
        .start_ports = uk_dpdk_start_ports,
        .stop_ports = uk_dpdk_stop_ports,
        .exchange = uk_dpdk_exchange,
    };
    return &ops;
}
