// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2027 unkernel contributors

#pragma once

#include <sched.h>
#include <unkernel.h>
#include <uk_runtime_abi.h>

/* Private Linux plugin ABI. No libdpdk headers or VM internals cross it. */
#define UK_DPDK_PLUGIN_ABI 1U

struct uk_dpdk_fabric;
struct uk_dpdk_ops {
    uint32_t version, size;
    uint32_t public_abi, runtime_abi;

    int (*main_start)(unsigned cpu, const cpu_set_t *management, unsigned queues);
    int (*worker_start)(unsigned cpu);
    unsigned (*lcore_id)(void);
    void (*worker_stop)(void);
    int (*cleanup)(void);
    int (*start_ports)(struct uk_dpdk_fabric **out, const uk_dpdk_config_t *config,
                       const cpu_set_t *management, uint8_t *base, uint64_t rw, uint64_t size);
    int (*stop_ports)(struct uk_dpdk_fabric *ports);
    int64_t (*exchange)(struct uk_dpdk_fabric *ports, unsigned cpu,
                        uint64_t op, uint64_t port, uint64_t arg);
};

UK_API const struct uk_dpdk_ops *uk_dpdk_plugin_init(void);
