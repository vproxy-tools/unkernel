// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#pragma once
#include "internal.h"
#include <sched.h>

int uk_dpdk_prepare(uk_vm_t *vm, uk_config_t *cfg, char *err, uint64_t cap);
void uk_dpdk_free(uk_vm_t *vm);
int uk_dpdk_pin_control(uk_vm_t *vm, cpu_set_t *saved);
int uk_dpdk_enter(uk_vcpu_t *vc);
void uk_dpdk_leave(uk_vcpu_t *vc);
int uk_dpdk_is_worker(const uk_vcpu_t *vc);
int64_t uk_dpdk_call(uk_vcpu_t *vc, const struct uk_yield_req *req);
