// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#pragma once

#include "dpdk.h"
#include "map.h"
#include <uk_runtime_abi.h>

#define UK_RX_BYTES (UK_DPDK_PAGE * UK_DPDK_PAGES)

struct uk_rx {
    struct rte_mempool *pool;
    uint8_t *base;
    uint64_t gpa;
    struct rte_mbuf *held[UK_DPDK_PAGES];
    uint32_t tokens[UK_DPDK_PAGES], sequence;
    uint64_t delivered, returned, exhausted, errors;
};

int uk_rx_open(struct uk_rx *r, struct uk_map *map, uint8_t *arena, uint64_t gpa,
               unsigned port, unsigned queue);
int uk_rx_close(struct uk_rx *r, unsigned port, unsigned queue);
struct rte_mbuf *uk_rx_alloc(struct uk_rx *r, struct rte_mempool *fallback);
int uk_rx_recycle(struct uk_rx *r, const struct uk_dpdk_batch *b);
int uk_rx_deliver(struct uk_rx *r, struct rte_mbuf *m, struct uk_dpdk_packet *out);
