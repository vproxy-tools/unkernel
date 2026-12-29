// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#include "dpdk/map.h"
#include <errno.h>
#include <stdio.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); return 1; } } while (0)
#define G (1ULL << 30)
#define P 4096ULL

static struct uk_map fresh(uint64_t base)
{
    return (struct uk_map){ .rw = 2 * P, .size = 64 * G, .base = base,
                            .mask = UINT64_MAX, .quota = UINT64_MAX };
}

int main(void)
{
    for (unsigned high = 0; high < 2; ++high) {
        uint64_t base = high ? 1ULL << 46 : 0;
        struct uk_map m = fresh(base);
        CHECK(!uk_map_begin(&m, UK_MAP_FULL, 2));
        CHECK(m.bytes == m.size - m.rw && m.pages == m.bytes / P);
        CHECK(m.count == 64 && m.devices == 3);
        CHECK(uk_map_translate(&m, 0, P) == UINT64_MAX);
        CHECK(uk_map_translate(&m, m.rw - 1, 2) == UINT64_MAX);
        CHECK(uk_map_translate(&m, 4 * G - 1, 2) == base + 4 * G - 1);
        CHECK(uk_map_translate(&m, 4 * G + P, P) == base + 4 * G + P);
        CHECK(uk_map_translate(&m, m.size - 1, 1) == base + m.size - 1);
        CHECK(uk_map_translate(&m, m.size - 1, 2) == UINT64_MAX);
        CHECK(uk_map_translate(&m, 4 * G, UINT64_MAX) == UINT64_MAX);
        CHECK(uk_map_translate(&m, G, 0) == UINT64_MAX);
        CHECK(!uk_map_pool(&m, 4 * G, P));
        uk_map_detach(&m, 1);
        uk_map_detach(&m, 1);
        CHECK(m.count == 64 && m.devices == 1);
        uk_map_detach(&m, 0);
        CHECK(!m.count && !m.bytes && m.mapped == m.unmapped);
    }

    struct uk_map gap = fresh(G);
    gap.gap = P;
    CHECK(!uk_map_begin(&gap, UK_MAP_FULL, 1));
    CHECK(uk_map_translate(&gap, gap.rw + G - 1, 2) == UINT64_MAX);
    CHECK(uk_map_translate(&gap, gap.rw + G, 1) == gap.rw + G * 2 + P);
    uk_map_detach(&gap, 0);

    for (unsigned n = 1; n <= 64; ++n) {
        struct uk_map m = fresh(G);
        m.fail_n = n;
        CHECK(uk_map_begin(&m, UK_MAP_FULL, 1) == -EIO);
        CHECK(!m.count && !m.bytes && !m.devices && m.unmapped == n - 1);
        m.fail_n = n;
        m.mapped = m.unmapped = 0;
        CHECK(!uk_map_begin(&m, UK_MAP_AUTO, 1));
        CHECK(m.mode == UK_MAP_POOL && m.fallback == -EIO && !m.count && !m.bytes);
        CHECK(!uk_map_pool(&m, 4 * G, P));
        CHECK(uk_map_pool(&m, 4 * G, P) == -EEXIST);
        CHECK(uk_map_translate(&m, 4 * G, P) == 5 * G);
        CHECK(uk_map_translate(&m, 4 * G - 1, 1) == UINT64_MAX);
        CHECK(uk_map_translate(&m, 4 * G, P + 1) == UINT64_MAX);
        uk_map_detach(&m, 0);
        CHECK(!m.count && !m.pages && m.mapped == m.unmapped);
    }
    struct uk_map m = fresh(0);
    m.mask = 4 * G - 1;
    CHECK(uk_map_begin(&m, UK_MAP_FULL, 1) == -ERANGE);
    CHECK(!uk_map_begin(&m, UK_MAP_POOL, 1));
    CHECK(uk_map_pool(&m, 4 * G, P) == -ERANGE);
    CHECK(uk_map_pool(&m, P, P) == -EINVAL);
    CHECK(uk_map_pool(&m, G + 1, P) == -EINVAL);
    CHECK(uk_map_pool(&m, G, 1) == -EINVAL);
    CHECK(!uk_map_pool(&m, G, P));
    CHECK(uk_map_translate(&m, 2 * G, 64) == UINT64_MAX);
    uk_map_detach(&m, 0);
    struct uk_map quota = fresh(G);
    quota.quota = 2 * G;
    CHECK(!uk_map_begin(&quota, UK_MAP_AUTO, 2) && quota.fallback == -ENOSPC);
    CHECK(!quota.count && quota.mapped == quota.unmapped);
    uk_map_detach(&quota, 0);
    uk_map_detach(&quota, 1);
    puts("PASS software map low/high, 4/64 GiB, gap, shared, alignment, fail 1..64, mask, quota");
    return 0;
}
