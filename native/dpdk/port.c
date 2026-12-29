// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#include "dpdk.h"
#include <rte_dev.h>
#include <rte_errno.h>
#include <rte_eth_ring.h>

static void drain(struct rte_ring *ring)
{
    if (!ring)
        return;
    void *obj;
    while (rte_ring_dequeue(ring, &obj) == 0)
        rte_pktmbuf_free(obj);
    rte_ring_free(ring);
}

// Call only after both producers and consumers have stopped.
int uk_dpdk_ring_close(struct uk_dpdk_port *p)
{
    int ret;
    if (p->started) {
        ret = rte_eth_dev_stop(p->id);
        if (ret)
            return ret;
        p->started = false;
    }
    if (p->attached) {
        ret = rte_eal_hotplug_remove("vdev", p->name);
        if (ret)
            return ret;
        p->attached = false;
    }
    for (unsigned q = 0; q < RTE_MAX(p->nrx, p->ntx); ++q) {
        drain(p->rx[q]);
        drain(p->tx[q]);
        p->rx[q] = p->tx[q] = NULL;
    }
    if (p->pool && !rte_mempool_full(p->pool))
        return -EBUSY;
    rte_mempool_free(p->pool);
    p->pool = NULL;
    return 0;
}

int uk_dpdk_ring_open(struct uk_dpdk_port *p, unsigned index, unsigned nrx, unsigned ntx)
{
    if (!nrx || !ntx || nrx > UK_RING_QUEUES || ntx > UK_RING_QUEUES)
        return -EINVAL;
    *p = (struct uk_dpdk_port){ .nrx = nrx, .ntx = ntx };
    int ret;
    char name[RTE_RING_NAMESIZE];
    snprintf(name, sizeof(name), "uk%u_pool", index);
    p->pool = rte_pktmbuf_pool_create(name, RTE_MAX(nrx, ntx) * 3 * UK_RING_SIZE - 1, 0, 0,
                                      RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (!p->pool)
        goto failed;
    const unsigned flags = RING_F_SP_ENQ | RING_F_SC_DEQ;
    for (unsigned q = 0; q < nrx; ++q) {
        snprintf(name, sizeof(name), "uk%u_rx%u", index, q);
        p->rx[q] = rte_ring_create(name, UK_RING_SIZE, SOCKET_ID_ANY, flags);
        if (!p->rx[q])
            goto failed;
    }
    for (unsigned q = 0; q < ntx; ++q) {
        snprintf(name, sizeof(name), "uk%u_tx%u", index, q);
        p->tx[q] = rte_ring_create(name, UK_RING_SIZE, SOCKET_ID_ANY, flags);
        if (!p->tx[q])
            goto failed;
    }
    snprintf(name, sizeof(name), "uk%u", index);
    snprintf(p->name, sizeof(p->name), "net_ring_uk%u", index);
    ret = rte_eth_from_rings(name, p->rx, nrx, p->tx, ntx, rte_socket_id());
    if (ret < 0)
        goto failed;
    p->id = ret;
    p->attached = true;
    struct rte_eth_dev_info info;
    ret = rte_eth_dev_info_get(p->id, &info);
    if (ret)
        goto rollback;
    if (strcmp(info.driver_name, "net_ring") || info.max_rx_queues < nrx ||
        info.max_tx_queues < ntx) {
        ret = -ENOTSUP;
        goto rollback;
    }
    const struct rte_eth_conf conf = {0};
    ret = rte_eth_dev_configure(p->id, nrx, ntx, &conf);
    if (ret)
        goto rollback;
    for (unsigned q = 0; q < nrx; ++q) {
        ret = rte_eth_rx_queue_setup(p->id, q, UK_RING_SIZE, SOCKET_ID_ANY, NULL, p->pool);
        if (ret)
            goto rollback;
    }
    for (unsigned q = 0; q < ntx; ++q) {
        ret = rte_eth_tx_queue_setup(p->id, q, UK_RING_SIZE, SOCKET_ID_ANY, NULL);
        if (ret)
            goto rollback;
    }
    ret = rte_eth_dev_start(p->id);
    if (ret)
        goto rollback;
    p->started = true;
    return 0;
failed:
    ret = rte_errno ? -rte_errno : -EIO;
rollback:
    uk_dpdk_ring_close(p);
    return ret;
}
