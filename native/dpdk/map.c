// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#include "map.h"
#include <errno.h>

#define PAGE 4096ULL
#define CHUNK (1ULL << 30)
#define CAPACITY 128U

static void rollback(struct uk_map *m, unsigned begin, unsigned end)
{
    while (end > begin) {
        struct uk_range *r = &m->ranges[--end];
        m->bytes -= r->size;
        m->pages -= r->size / PAGE;
        *r = (struct uk_range){0};
        ++m->unmapped;
    }
}

static int append(struct uk_map *m, uint64_t gpa, uint64_t size)
{
    unsigned first = atomic_load(&m->count), n = first;
    if (!size || ((m->base | gpa | size | m->gap) % PAGE) ||
        gpa < m->rw || gpa >= m->size || size > m->size - gpa)
        return -EINVAL;
    int ret = 0;
    while (size) {
        uint64_t len = size > CHUNK ? CHUNK : size;
        uint64_t addr, offset;
        if (n == CAPACITY || len > m->quota - m->bytes) {
            ret = -ENOSPC;
            break;
        }
        if (__builtin_mul_overflow(m->gap, (uint64_t)n, &offset) ||
            __builtin_add_overflow(m->base, gpa, &addr) ||
            __builtin_add_overflow(addr, offset, &addr) ||
            addr > m->mask || len - 1 > m->mask - addr || addr + len - 1 == UINT64_MAX) {
            ret = -ERANGE;
            break;
        }
        for (unsigned i = 0; i < n; ++i) {
            const struct uk_range *r = m->ranges + i;
            if ((gpa < r->gpa + r->size && r->gpa < gpa + len) ||
                (addr < r->iova + r->size && r->iova < addr + len)) {
                ret = -EEXIST;
                break;
            }
        }
        if (ret)
            break;
        if (m->fail_n == m->mapped + 1) {
            m->fail_n = 0;
            ret = -EIO;
            break;
        }
        m->ranges[n++] = (struct uk_range){ gpa, addr, len };
        m->bytes += len;
        m->pages += len / PAGE;
        m->mapped++;
        gpa += len;
        size -= len;
    }
    if (ret)
        rollback(m, first, n);
    else
        atomic_store_explicit(&m->count, n, memory_order_release);
    return ret;
}

int uk_map_begin(struct uk_map *m, unsigned policy, unsigned devices)
{
    if (policy > UK_MAP_FULL || m->devices || !devices || devices > 2 ||
        !m->rw || m->rw >= m->size || ((m->rw | m->size) % PAGE))
        return -EINVAL;
    m->fallback = 0;
    m->mode = UK_MAP_POOL;
    if (policy != UK_MAP_POOL) {
        int ret = append(m, m->rw, m->size - m->rw);
        if (ret && policy == UK_MAP_FULL)
            return ret;
        m->fallback = ret;
        if (!ret)
            m->mode = UK_MAP_FULL;
    }
    m->devices = (1U << devices) - 1;
    return 0;
}

int uk_map_pool(struct uk_map *m, uint64_t gpa, uint64_t size)
{
    if (!m->devices || ((gpa | size) % PAGE))
        return -EINVAL;
    if (m->mode == UK_MAP_FULL)
        return uk_map_translate(m, gpa, size) == UINT64_MAX ? -ERANGE : 0;
    return append(m, gpa, size);
}

uint64_t uk_map_translate(const struct uk_map *m, uint64_t gpa, uint64_t size)
{
    unsigned n = atomic_load_explicit(&m->count, memory_order_acquire);
    if (!size || gpa >= m->size || size > m->size - gpa)
        return UINT64_MAX;
    for (unsigned i = 0; i < n; ++i) {
        const struct uk_range *r = &m->ranges[i];
        if (gpa < r->gpa || gpa - r->gpa >= r->size)
            continue;
        uint64_t len = r->size - (gpa - r->gpa);
        while (size > len) {
            if (++i >= n || m->ranges[i].gpa != gpa + len ||
                m->ranges[i].iova != r->iova + (gpa - r->gpa) + len)
                return UINT64_MAX;
            len += m->ranges[i].size;
        }
        return r->iova + (gpa - r->gpa);
    }
    return UINT64_MAX;
}

void uk_map_detach(struct uk_map *m, unsigned device)
{
    if (device > 1 || !(m->devices & (1U << device)))
        return;
    m->devices &= ~(1U << device);
    if (!m->devices)
        rollback(m, 0, atomic_exchange(&m->count, 0));
}
