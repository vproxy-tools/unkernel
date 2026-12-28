/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Desktop only. Never use a kernel-supplied address as a protection range. */
#ifndef _WIN32
#define _GNU_SOURCE
#include <sys/mman.h>
#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#endif
#endif
#include "internal.h"
#include <stdlib.h>
#include <string.h>

struct block {
    uint32_t bytes; /* nonzero only at the first page */
    int published;
};

struct uk_bpf_pool {
    uk_mutex_t lock;
    uint8_t *base;
    size_t page;
    struct block block[UK_BPF_POOL_BYTES / 4096];
};

struct uk_bpf_pool *uk_bpf_pool_create(const uk_arena_t *arena, uint64_t page)
{
    if ((arena->code_prefix != UK_BPF_POOL_BYTES && arena->code_prefix != UK_BPF_FAR_PREFIX) ||
        page < 4096 || page > 65536 || (page & (page - 1)))
        return NULL;
    struct uk_bpf_pool *pool = calloc(1, sizeof(*pool));
    if (!pool)
        return NULL;
    pool->base = arena->base - arena->code_prefix;
    pool->page = (size_t)page;
    uk_mutex_init(&pool->lock);
    return pool;
}

/* Called only after all vCPUs have stopped, even if an arena handle survives. */
void uk_bpf_pool_destroy(struct uk_bpf_pool *pool)
{
    if (!pool)
        return;
#ifdef _WIN32
    VirtualFree(pool->base, UK_BPF_POOL_BYTES, MEM_DECOMMIT);
#else
    mprotect(pool->base, UK_BPF_POOL_BYTES, PROT_NONE);
    madvise(pool->base, UK_BPF_POOL_BYTES, MADV_DONTNEED);
#endif
    uk_mutex_destroy(&pool->lock);
    free(pool);
}

static size_t pages(const struct uk_bpf_pool *pool, uint32_t bytes)
{
    return (bytes + pool->page - 1) / pool->page;
}

static int64_t allocate(struct uk_bpf_pool *pool, uint32_t bytes)
{
    size_t need = pages(pool, bytes), start = 0;
    for (size_t i = 0; i < UK_BPF_POOL_BYTES / pool->page;) {
        if (pool->block[i].bytes) {
            i += pages(pool, pool->block[i].bytes);
            start = i;
            continue;
        }
        if (++i - start != need)
            continue;
        uint8_t *p = pool->base + start * pool->page;
        size_t len = need * pool->page;
#ifdef _WIN32
        if (!VirtualAlloc(p, len, MEM_COMMIT, PAGE_READWRITE))
            return -12;
#else
        if (mprotect(p, len, PROT_READ | PROT_WRITE))
            return -12;
        /* MADV_DONTNEED doesn't guarantee zeroed pages on every host. */
        memset(p, 0, len);
#endif
        pool->block[start].bytes = bytes;
        return (int64_t)(uintptr_t)p;
    }
    return -12;
}

static int change(struct uk_bpf_pool *pool, uint64_t op, uint64_t address, uint32_t bytes)
{
    uint64_t off = address - (uintptr_t)pool->base;
    if (off >= UK_BPF_POOL_BYTES || off % pool->page)
        return -22;
    struct block *b = &pool->block[off / pool->page];
    if (b->bytes != bytes)
        return -22;
    uint8_t *p = pool->base + off;
    size_t len = pages(pool, bytes) * pool->page;
    if (op == UK_BPF_CODE_FREE) {
#ifdef _WIN32
        if (!VirtualFree(p, len, MEM_DECOMMIT))
            return -1;
#else
        if (mprotect(p, len, PROT_NONE))
            return -1;
        (void)madvise(p, len, MADV_DONTNEED);
#endif
        b->bytes = 0;
        b->published = 0;
        return 0;
    }
    if (op != UK_BPF_CODE_PUBLISH || b->published)
        return -22;
#ifdef _WIN32
    DWORD old;
    if (!VirtualProtect(p, len, PAGE_EXECUTE_READ, &old))
        return -1;
    b->published = 1;
    if (!FlushInstructionCache(GetCurrentProcess(), p, len))
        return -1; /* only FREE may follow */
#else
    if (mprotect(p, len, PROT_READ | PROT_EXEC))
        return -1;
#ifdef __APPLE__
    sys_icache_invalidate(p, len);
#else
    __builtin___clear_cache((char *)p, (char *)p + len);
#endif
    b->published = 1;
#endif
    return 0;
}

int64_t uk_bpf_code(struct uk_bpf_pool *pool, uint64_t op, uint64_t address, uint64_t bytes)
{
    if (!pool)
        return -1;
    if (!bytes || (op == UK_BPF_CODE_ALLOC && address))
        return -22;
    if (bytes > UK_BPF_POOL_BYTES)
        return -12;
    uk_mutex_lock(&pool->lock);
    int64_t result = op == UK_BPF_CODE_ALLOC ? allocate(pool, (uint32_t)bytes)
                                             : change(pool, op, address, (uint32_t)bytes);
    uk_mutex_unlock(&pool->lock);
    return result;
}
