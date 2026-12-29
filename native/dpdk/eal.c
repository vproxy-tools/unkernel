// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include "dpdk.h"
#include <stdatomic.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_lcore.h>

static int bind_thread(const cpu_set_t *mask)
{
    cpu_set_t actual;
    if (sched_setaffinity(0, sizeof(*mask), mask) ||
        sched_getaffinity(0, sizeof(actual), &actual))
        return -errno;
    return CPU_EQUAL(mask, &actual) ? 0 : -EINVAL;
}

int uk_dpdk_main_start(unsigned cpu, const cpu_set_t *management, unsigned queues)
{
    static atomic_flag used = ATOMIC_FLAG_INIT;
    cpu_set_t allowed = *management;
    if (cpu >= CPU_SETSIZE || CPU_ISSET(cpu, &allowed) || !CPU_COUNT(&allowed))
        return -EINVAL;
    if (atomic_flag_test_and_set(&used))
        return -EALREADY;

    // EAL subtracts its lcores from this mask to place control threads.
    CPU_SET(cpu, &allowed);
    int ret = bind_thread(&allowed);
    if (ret)
        return ret;
    /* Without hugepages each of the three rings' worth of mbufs can
     * consume a 4 KiB page. Leave space for EAL, metadata and rings. */
    unsigned mib = 32 + (queues * 3 * UK_RING_SIZE + 255) / 256;
    char map[48], memory[16];
    snprintf(memory, sizeof(memory), "%u", RTE_MAX(128U, mib));
    snprintf(map, sizeof(map), "--lcores=0@%u", cpu);
    char *args[] = { "unkernel", map, "--main-lcore=0", "--no-pci", "--no-huge",
                     "--no-shconf", "--no-telemetry", "--iova-mode=va", "-m", memory, NULL };
    if (rte_eal_init(RTE_DIM(args) - 1, args) < 0)
        return rte_errno ? -rte_errno : -EIO;
    cpu_set_t actual;
    if (rte_lcore_id() != 0 || rte_lcore_count() != 1 ||
        sched_getaffinity(0, sizeof(actual), &actual) ||
        CPU_COUNT(&actual) != 1 || !CPU_ISSET(cpu, &actual) ||
        rte_eth_dev_count_avail()) {
        rte_eal_cleanup();
        return -EPROTO;
    }
    return 0;
}

int uk_dpdk_worker_start(unsigned cpu)
{
    cpu_set_t mask;
    if (cpu >= CPU_SETSIZE)
        return -EINVAL;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    int ret = bind_thread(&mask);
    if (ret)
        return ret;
    if (rte_thread_register() < 0)
        return rte_errno ? -rte_errno : -EIO;
    return 0;
}
