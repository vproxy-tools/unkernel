// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#pragma once
#include <stdatomic.h>
#include <stdint.h>

/* Software-only IOVA model. No entry here authorizes hardware DMA. */
enum { UK_MAP_AUTO, UK_MAP_POOL, UK_MAP_FULL };
struct uk_range {
    uint64_t gpa, iova, size;
};

struct uk_map {
    uint64_t rw, size, base, mask, gap, quota;
    unsigned fail_n, devices, mode;
    int fallback;
    uint64_t bytes, pages;
    unsigned mapped, unmapped;
    atomic_uint count;
    struct uk_range ranges[128];
};

/* Control is serialized. Published ranges remain immutable until all
 * device users have stopped. base is the IOVA corresponding to GPA 0. */
int uk_map_begin(struct uk_map *m, unsigned policy, unsigned devices);
int uk_map_pool(struct uk_map *m, uint64_t gpa, uint64_t size);
uint64_t uk_map_translate(const struct uk_map *m, uint64_t gpa, uint64_t size);
void uk_map_detach(struct uk_map *m, unsigned device);
