/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "../internal.h"

struct uk_bpf_block {
    uint32_t bytes; /* nonzero only at the first page */
    int published;
};

struct uk_bpf_pool {
    uk_mutex_t lock;
    uint8_t *base;
    size_t page;
    struct uk_bpf_block block[UK_BPF_POOL_BYTES / 4096];
};
