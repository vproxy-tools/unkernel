// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#ifndef UK_DPDK_H
#define UK_DPDK_H

#include <sched.h>
#include <rte_ethdev.h>
#include <rte_ring.h>

#define UK_RING_SIZE 1024
#define UK_RING_QUEUES ((unsigned)RTE_MIN(RTE_PMD_RING_MAX_RX_RINGS, RTE_PMD_RING_MAX_TX_RINGS))

struct uk_dpdk_port {
    struct rte_ring *rx[RTE_PMD_RING_MAX_RX_RINGS];
    struct rte_ring *tx[RTE_PMD_RING_MAX_TX_RINGS];
    struct rte_mempool *pool;
    uint16_t id, nrx, ntx;
    bool attached, started;
    char name[RTE_RING_NAMESIZE];
};

int uk_dpdk_main_start(unsigned cpu, const cpu_set_t *management, unsigned queues);
int uk_dpdk_worker_start(unsigned cpu);
int uk_dpdk_ring_open(struct uk_dpdk_port *p, unsigned index, unsigned nrx, unsigned ntx);
int uk_dpdk_ring_close(struct uk_dpdk_port *p);

#endif
