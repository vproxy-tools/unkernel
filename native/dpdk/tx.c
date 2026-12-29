// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#include "tx.h"
#include <stdlib.h>

struct uk_tx_record {
    struct rte_mbuf_ext_shared_info shinfo[UK_DPDK_TX_SEGS];
    struct uk_tx *queue;
    atomic_uint refs;
    uint64_t token, last;
    bool accepted;
};

int uk_tx_init(struct uk_tx *t)
{
    t->slots = calloc(UK_DPDK_TX_DEPTH, sizeof(*t->slots));
    return t->slots ? 0 : -ENOMEM;
}

/* One temporary reference survives submission. Even if the PMD frees
 * every segment before burst returns, only the accepted prefix can
 * publish tokens. The callback never calls into the guest. */
static void put(struct uk_tx_record *r)
{
    if (atomic_fetch_sub_explicit(&r->refs, 1, memory_order_acq_rel) != 1)
        return;
    if (r->accepted) {
        unsigned i = r->token % UK_DPDK_TX_DEPTH;
        atomic_fetch_or_explicit(&r->queue->ready[i / 64], 1ULL << (i % 64),
                                 memory_order_release);
    } else {
        r->token = 0;
    }
}

static void release_segment(void *addr, void *opaque)
{
    (void)addr;
    put(opaque);
}

void uk_tx_reap(struct uk_tx *t, struct uk_dpdk_batch *b)
{
    b->completion_count = 0;
    if (t->shared == t->completed + t->retired)
        return;
    /* Single consumer. Leave the rest of a full word for a later poll. */
    for (unsigned n = 0; n < RTE_DIM(t->ready); ++n) {
        unsigned w = t->cursor++ % RTE_DIM(t->ready);
        uint64_t pending = atomic_load_explicit(&t->ready[w], memory_order_acquire);
        if (!pending)
            continue;
        uint64_t clear = 0;
        while (pending && b->completion_count < UK_DPDK_BURST) {
            unsigned i = __builtin_ctzll(pending);
            struct uk_tx_record *r = &t->slots[64 * w + i];
            pending &= pending - 1;
            clear |= 1ULL << i;
            b->completed[b->completion_count++] = r->token;
            r->token = 0;
            ++t->completed;
        }
        atomic_fetch_and_explicit(&t->ready[w], ~clear, memory_order_relaxed);
        if (b->completion_count == UK_DPDK_BURST)
            break;
    }
}

/* Called only after excluding the peer and flushing the PMD's TX ring.
 * A successful DOWN acknowledges every remaining token in this generation. */
int uk_tx_drain(struct uk_tx *t)
{
    if (!t->slots)
        return 0;
    for (unsigned i = 0; i < UK_DPDK_TX_DEPTH; ++i)
        if (atomic_load(&t->slots[i].refs))
            return -EBUSY;
    for (unsigned i = 0; i < UK_DPDK_TX_DEPTH; ++i) {
        if (t->slots[i].token) {
            t->slots[i].token = 0;
            t->retired++;
        }
    }
    for (unsigned w = 0; w < RTE_DIM(t->ready); ++w)
        atomic_store(&t->ready[w], 0);
    return t->shared == t->completed + t->retired ? 0 : -EIO;
}

int uk_tx_close(struct uk_tx *t, unsigned port, unsigned q)
{
    int ret = uk_tx_drain(t);
    fprintf(stderr, "DPDK tx port=%u queue=%u shared=%lu copied=%lu segments=%lu "
            "completed=%lu retired=%lu rejected=%lu errors=%lu baseline=%lu "
            "unmapped=%lu limit=%lu frag_list=%lu close=%d\n",
            port, q, t->shared, t->copied, t->segments, t->completed, t->retired,
            t->rejected, t->errors, t->reasons[UK_DPDK_TX_BASELINE],
            t->reasons[UK_DPDK_TX_UNMAPPED], t->reasons[UK_DPDK_TX_LIMIT],
            t->reasons[UK_DPDK_TX_FRAG_LIST], ret);
    if (!ret) {
        free(t->slots);
        t->slots = NULL;
    }
    return ret;
}

static struct rte_mbuf *build(struct uk_tx *t, struct rte_mempool *pool, uint8_t *arena,
                              const struct uk_map *map, const struct uk_dpdk_tx *tx,
                              struct uk_tx_record **record)
{
    if (!tx->count || tx->count > UK_DPDK_TX_SEGS || tx->reason >= UK_DPDK_TX_REASONS)
        goto bad;
    unsigned bytes = 0;
    uint64_t iova[UK_DPDK_TX_SEGS];
    for (unsigned j = 0; j < tx->count; ++j) {
        uint64_t a = tx->seg[j].gpa, len = tx->seg[j].len;
        if (!len || len > UK_DPDK_FRAME - bytes || a < map->rw ||
            a >= map->size || len > map->size - a)
            goto bad;
        bytes += len;
        iova[j] = uk_map_translate(map, a, len);
        if (!tx->reason && iova[j] == UINT64_MAX)
            goto bad;
    }
    if (bytes < RTE_ETHER_HDR_LEN)
        goto bad;
    if (tx->reason) {
        if (tx->token || tx->count != 1)
            goto bad;
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        if (!m)
            return NULL;
        void *dst = rte_pktmbuf_append(m, bytes);
        if (!dst) {
            rte_pktmbuf_free(m);
            return NULL;
        }
        memcpy(dst, arena + tx->seg[0].gpa, bytes);
        return m;
    }
    struct uk_tx_record *r = &t->slots[tx->token % UK_DPDK_TX_DEPTH];
    if (!tx->token || r->token || tx->token <= r->last)
        goto bad;
    struct rte_mbuf *parts[UK_DPDK_TX_SEGS];
    if (rte_pktmbuf_alloc_bulk(pool, parts, tx->count))
        return NULL;
    *record = r;
    r->queue = t;
    r->accepted = false;
    r->last = r->token = tx->token;
    atomic_store(&r->refs, tx->count + 1);
    for (unsigned j = 0; j < tx->count; ++j) {
        struct rte_mbuf *m = parts[j];
        struct rte_mbuf_ext_shared_info *s = &r->shinfo[j];
        s->free_cb = release_segment;
        s->fcb_opaque = r;
        rte_mbuf_ext_refcnt_set(s, 1);
        rte_pktmbuf_attach_extbuf(m, arena + tx->seg[j].gpa, iova[j], tx->seg[j].len, s);
        m->data_off = 0;
        m->pkt_len = m->data_len = tx->seg[j].len;
        m->next = j + 1 < tx->count ? parts[j + 1] : NULL;
    }
    parts[0]->nb_segs = tx->count;
    parts[0]->pkt_len = bytes;
    return parts[0];
bad:
    t->errors++;
    return NULL;
}

unsigned uk_tx_submit(struct uk_tx *t, struct rte_mempool *pool, uint8_t *arena,
                      const struct uk_map *map, struct uk_dpdk_batch *batch,
                      unsigned count, uk_send_fn send, void *opaque)
{
    struct rte_mbuf *frames[UK_DPDK_BURST];
    struct uk_tx_record *refs[UK_DPDK_BURST] = {0};
    uint32_t reason[UK_DPDK_BURST], segments[UK_DPDK_BURST];
    unsigned n;
    if (count > UK_DPDK_BURST)
        return 0;
    for (n = 0; n < count; ++n) {
        struct uk_dpdk_tx tx = batch->tx[n];
        frames[n] = build(t, pool, arena, map, &tx, &refs[n]);
        if (!frames[n])
            break;
        reason[n] = tx.reason;
        segments[n] = tx.count;
    }
    unsigned sent = n ? send(opaque, frames, n) : 0;
    for (unsigned i = 0; i < n; ++i) {
        if (i >= sent) {
            rte_pktmbuf_free(frames[i]);
        } else if (refs[i]) {
            refs[i]->accepted = true;
            t->shared++;
            t->segments += segments[i];
        } else {
            t->copied++;
            ++t->reasons[reason[i]];
        }
        if (refs[i])
            put(refs[i]);
    }
    t->rejected += count - sent;
    return sent;
}
