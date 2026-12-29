// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#include "rx.h"
#include <rte_errno.h>

#define PAD (UK_DPDK_HEAD - RTE_PKTMBUF_HEADROOM)
#define ROOM (UK_DPDK_FRAME + RTE_PKTMBUF_HEADROOM)
#define CANARY 0x7a51a599U

_Static_assert(RTE_PKTMBUF_HEADROOM <= UK_DPDK_HEAD, "RX headroom");
_Static_assert(PAD + ROOM + sizeof(uint32_t) <= UK_DPDK_PAGE, "RX tail");

int uk_rx_open(struct uk_rx *r, struct uk_map *map, uint8_t *arena, uint64_t gpa,
               unsigned port, unsigned queue)
{
    if (r->pool || (gpa % UK_DPDK_PAGE) || gpa < map->rw || gpa >= map->size ||
        UK_RX_BYTES > map->size - gpa || map->gap || map->base != (uintptr_t)arena)
        return -EINVAL;
    struct rte_pktmbuf_extmem ext[UK_DPDK_PAGES];
    for (unsigned i = 0; i < UK_DPDK_PAGES; i++) {
        uint8_t *buf = arena + gpa + i * UK_DPDK_PAGE + PAD;
        ext[i] = (struct rte_pktmbuf_extmem){
            .buf_ptr = buf, .buf_iova = (uintptr_t)buf, .buf_len = ROOM, .elt_size = ROOM,
        };
    }
    char name[RTE_MEMPOOL_NAMESIZE];
    snprintf(name, sizeof(name), "uk_ext_%u_%u", port, queue);
    /* net_ring only passes pointers. No extmem or VFIO registration
     * is necessary for this software-only device. */
    struct rte_mempool *mp = rte_pktmbuf_pool_create_extbuf(name, UK_DPDK_PAGES, 0,
                                      0, ROOM, SOCKET_ID_ANY, ext, UK_DPDK_PAGES);
    if (!mp)
        return rte_errno ? -rte_errno : -ENOMEM;
    int ret = uk_map_pool(map, gpa, UK_RX_BYTES);
    if (ret) {
        rte_mempool_free(mp);
        return ret;
    }
    r->base = arena + gpa;
    r->gpa = gpa;
    r->pool = mp;
    fprintf(stderr, "DPDK external port=%u queue=%u gpa=%lu bytes=%u mapped=%lu\n",
            port, queue, gpa, UK_RX_BYTES, map->bytes);
    return 0;
}

struct rte_mbuf *uk_rx_alloc(struct uk_rx *r, struct rte_mempool *fallback)
{
    if (!r->pool)
        return rte_pktmbuf_alloc(fallback);
    struct rte_mbuf *m = rte_pktmbuf_alloc(r->pool);
    if (!m)
        r->exhausted++;
    else
        *rte_pktmbuf_mtod_offset(m, uint32_t *, UK_DPDK_FRAME) = CANARY;
    return m;
}

int uk_rx_recycle(struct uk_rx *r, const struct uk_dpdk_batch *b)
{
    uint32_t count = b->recycle_count;
    if (count > UK_DPDK_BURST)
        return -EINVAL;
    for (unsigned i = 0; i < count; ++i) {
        uint32_t token = b->recycle[i], index = token % UK_DPDK_PAGES;
        if (!r->held[index] || r->tokens[index] != token) {
            r->errors++;
            return -ESTALE;
        }
        rte_pktmbuf_free(r->held[index]);
        r->held[index] = NULL;
        r->returned++;
    }
    return 0;
}

int uk_rx_deliver(struct uk_rx *r, struct rte_mbuf *m, struct uk_dpdk_packet *out)
{
    uintptr_t data = rte_pktmbuf_mtod(m, uintptr_t);
    uint64_t offset = data - (uintptr_t)r->base;
    unsigned index = offset / UK_DPDK_PAGE;
    if (m->pool != r->pool || offset >= UK_RX_BYTES || offset % UK_DPDK_PAGE != UK_DPDK_HEAD ||
        rte_mbuf_data_iova(m) != data || m->nb_segs != 1 || m->pkt_len != m->data_len ||
        m->pkt_len > UK_DPDK_FRAME || r->held[index] ||
        *rte_pktmbuf_mtod_offset(m, uint32_t *, UK_DPDK_FRAME) != CANARY) {
        ++r->errors;
        return -EIO;
    }
    if (!(++r->sequence << 8))
        ++r->sequence;
    r->tokens[index] = (r->sequence << 8) | index;
    r->held[index] = m;
    r->delivered++;
    *out = (struct uk_dpdk_packet){
        .gpa = r->gpa + offset, .len = m->pkt_len, .flags = r->tokens[index],
    };
    return 0;
}

int uk_rx_close(struct uk_rx *r, unsigned port, unsigned queue)
{
    if (!r->pool)
        return 0;
    /* The PMD and peer are stopped, and no vCPU can poll again.
     * Retire outstanding headers without reissuing the guest pages. */
    unsigned retired = 0;
    for (unsigned i = 0; i < UK_DPDK_PAGES; i++) {
        if (r->held[i]) {
            rte_pktmbuf_free(r->held[i]);
            r->held[i] = NULL;
            retired++;
        }
    }
    int ret = rte_mempool_full(r->pool) ? 0 : -EBUSY;
    fprintf(stderr, "DPDK shared port=%u queue=%u delivered=%lu returned=%lu "
            "retired=%u exhausted=%lu errors=%lu close=%d\n", port, queue,
            r->delivered, r->returned, retired, r->exhausted, r->errors, ret);
    if (!ret) {
        rte_mempool_free(r->pool);
        r->pool = NULL;
    }
    return ret;
}
