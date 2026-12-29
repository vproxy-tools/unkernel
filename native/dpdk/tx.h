// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#pragma once

#include "dpdk.h"
#include "map.h"
#include <uk_runtime_abi.h>

struct uk_tx_record;
struct uk_tx {
    struct uk_tx_record *slots;
    uint64_t shared, copied, segments, completed, retired, rejected, errors;
    uint64_t reasons[UK_DPDK_TX_REASONS];
    atomic_uint_fast64_t ready[UK_DPDK_TX_DEPTH / 64];
    unsigned cursor;
};

int uk_tx_init(struct uk_tx *t);
int uk_tx_drain(struct uk_tx *t);
int uk_tx_close(struct uk_tx *t, unsigned port, unsigned q);
void uk_tx_reap(struct uk_tx *t, struct uk_dpdk_batch *b);
typedef uint16_t (*uk_send_fn)(void *, struct rte_mbuf **, uint16_t);
unsigned uk_tx_submit(struct uk_tx *t, struct rte_mempool *pool, uint8_t *arena,
                      const struct uk_map *map, struct uk_dpdk_batch *batch,
                      unsigned count, uk_send_fn send, void *opaque);
