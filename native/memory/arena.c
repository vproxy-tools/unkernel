/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _WIN32
#define _GNU_SOURCE
#include <errno.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uk_rwlock_t g_arena_lock = UK_RWLOCK_INIT;
static uk_arena_t *g_arena_head = NULL;

#ifndef UK_IOS
static void arena_register(uk_arena_t *a)
{
    uk_rwlock_wrlock(&g_arena_lock);
    a->next = g_arena_head;
    g_arena_head = a;
    uk_rwlock_wrunlock(&g_arena_lock);
}

#endif

static void arena_unregister(uk_arena_t *a)
{
    uk_rwlock_wrlock(&g_arena_lock);
    uk_arena_t **pp = &g_arena_head;
    while (*pp) {
        if (*pp == a) {
            *pp = a->next;
            break;
        }
        pp = &(*pp)->next;
    }
    uk_rwlock_wrunlock(&g_arena_lock);
}

#ifdef UK_IOS
/* Called from the regression host outside callbacks. Observe the registry
 * under the same lock as final unregistration, without extending ownership. */
void uk_ios_snapshot(uint64_t *values)
{
    uk_rwlock_rdlock(&g_arena_lock);
    uk_arena_t *a = g_arena_head;
    if (a) {
        uk_mutex_lock(&a->report_lock);
        values[0] = (uintptr_t)a->base;
        values[1] = uk_a_load_i32(&a->vcpus);
        for (struct uk_view *v = a->views; v; v = v->next)
            values[2]++;
        values[3] = a->batches;
        values[4] = a->remapped;
        values[5] = a->report_ns;
        uk_mutex_unlock(&a->report_lock);
    }
    uk_rwlock_rdunlock(&g_arena_lock);
}

uk_arena_t *uk_arena_borrow(uint8_t *base, uint64_t size, uint64_t rw,
                            char *err, uint64_t err_cap)
{
    uk_arena_t *a = calloc(1, sizeof(*a));
    if (!a) {
        uk_set_err(err, err_cap, "out of memory borrowing arena");
        return NULL;
    }
    a->base = base;
    a->size = size;
    a->rw_start = rw;
    a->alignment = getpagesize();
    a->refcnt = 1;
    uk_rwlock_wrlock(&g_arena_lock);
    if (g_arena_head) {
        uk_rwlock_wrunlock(&g_arena_lock);
        free(a);
        uk_set_err(err, err_cap, "kernel mapping busy");
        return NULL;
    }
    uk_mutex_init(&a->report_lock);
    g_arena_head = a;
    uk_rwlock_wrunlock(&g_arena_lock);
    return a;
}
#else
#ifndef _WIN32
static uint8_t *posix_mmap_aligned(void *hint, uint64_t size, uint64_t min_align)
{
    long ps = sysconf(_SC_PAGESIZE);
    uint64_t page_sz = (ps > 0) ? (uint64_t)ps : 4096ULL;
    uint64_t extra = (min_align > page_sz) ? (min_align - page_sz) : 0ULL;
    uint64_t alloc_size = size + extra;

    void *raw_p = mmap(hint, (size_t)alloc_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw_p == MAP_FAILED)
        return NULL;

    uintptr_t raw = (uintptr_t)raw_p;
    uintptr_t aligned = (raw + (uintptr_t)min_align - 1U) & ~((uintptr_t)min_align - 1U);
    if (aligned > raw) {
        munmap((void *)raw, (size_t)(aligned - raw));
    }
    uintptr_t tail_start = aligned + (uintptr_t)size;
    uintptr_t raw_end = raw + (uintptr_t)alloc_size;
    if (raw_end > tail_start) {
        munmap((void *)tail_start, (size_t)(raw_end - tail_start));
    }
    return (uint8_t *)aligned;
}
#endif

static uk_arena_t *arena_try_alloc(uint64_t size, uint64_t min_align, int force_high,
                                   size_t prefix, char *err, uint64_t err_cap)
{
    if (size < 0x40000ULL) {
        uk_set_err(err, err_cap, "arena size too small (%llu bytes)", (unsigned long long)size);
        return NULL;
    }
    if (size > UK_MAX_MEMORY_BYTES) {
        uk_set_err(err, err_cap, "arena size exceeds %llu GiB per-VM limit (%llu bytes)",
                   (unsigned long long)(UK_MAX_MEMORY_BYTES >> 30), (unsigned long long)size);
        return NULL;
    }
    if (min_align < 65536ULL)
        min_align = 65536ULL;
    if ((min_align & (min_align - 1ULL)) != 0) {
        uk_set_err(err, err_cap, "arena alignment must be power of two (%llu)", (unsigned long long)min_align);
        return NULL;
    }

    /* Reserve code and RAM together for relative calls. The prefix is
     * outside the GPA space and preserves the kernel alignment. */
    size += prefix;
    uint8_t *base = NULL;

#ifdef _WIN32
    /* Windows VirtualAlloc granularity is 64 KiB. */
    if (min_align > 65536ULL) {
        uk_set_err(err, err_cap, "arena alignment > 64 KiB not supported yet (%llu)", (unsigned long long)min_align);
        return NULL;
    }

    DWORD alloc_flags = MEM_RESERVE | (prefix ? 0 : MEM_COMMIT);
    if (force_high) {
        base = (uint8_t *)VirtualAlloc(NULL, (SIZE_T)size, alloc_flags | MEM_TOP_DOWN, PAGE_READWRITE);
        if (base && (uintptr_t)base <= 0x100000000ULL) {
            VirtualFree(base, 0, MEM_RELEASE);
            base = NULL;
        }
        if (!base) {
            /* Probe deterministic high hints above 4 GiB */
            for (uint64_t hint = 0x0000000200000000ULL;
                 hint < 0x0000010000000000ULL;
                 hint += 0x0000000100000000ULL) {
                base = (uint8_t *)VirtualAlloc((LPVOID)(uintptr_t)hint, (SIZE_T)size,
                                               alloc_flags, PAGE_READWRITE);
                if (base)
                    break;
            }
        }
    } else {
        base = (uint8_t *)VirtualAlloc(NULL, (SIZE_T)size, alloc_flags, PAGE_READWRITE);
    }

    if (!base) {
        uk_set_err(err, err_cap, "VirtualAlloc(%llu bytes, force_high=%d) failed: %lu",
                   (unsigned long long)size, force_high, (unsigned long)GetLastError());
        return NULL;
    }

    if (((uintptr_t)base & (min_align - 1ULL)) != 0) {
        VirtualFree(base, 0, MEM_RELEASE);
        uk_set_err(err, err_cap, "VirtualAlloc returned unaligned base %p for align %llu",
                   (void *)base, (unsigned long long)min_align);
        return NULL;
    }

    if (force_high && (uintptr_t)base <= 0x100000000ULL) {
        VirtualFree(base, 0, MEM_RELEASE);
        uk_set_err(err, err_cap, "failed to allocate Arena above 4 GiB (got %p)", (void *)base);
        return NULL;
    }

    /* Protect [0x00000 .. 0x10000) as NOACCESS guard region */
    DWORD old_prot = 0;
    if ((prefix && !VirtualAlloc(base + prefix, size - prefix, MEM_COMMIT, PAGE_READWRITE)) ||
        !VirtualProtect(base + prefix, 0x10000, PAGE_NOACCESS, &old_prot)) {
        DWORD le = GetLastError();
        VirtualFree(base, 0, MEM_RELEASE);
        uk_set_err(err, err_cap, "VirtualProtect guard region failed: %lu", (unsigned long)le);
        return NULL;
    }
#else
    if (min_align > (16ULL << 20)) {
        uk_set_err(err, err_cap, "arena alignment too large (%llu)", (unsigned long long)min_align);
        return NULL;
    }

    base = posix_mmap_aligned(NULL, size, min_align);
    if (force_high && base && (uintptr_t)base <= 0x100000000ULL) {
        munmap(base, (size_t)size);
        base = NULL;
    }
    if (force_high && !base) {
        for (uint64_t hint = 0x0000000200000000ULL;
             hint < 0x0000010000000000ULL;
             hint += 0x0000000100000000ULL) {
            base = posix_mmap_aligned((void *)(uintptr_t)hint, size, min_align);
            if (base && (uintptr_t)base > 0x100000000ULL)
                break;
            if (base) {
                munmap(base, (size_t)size);
                base = NULL;
            }
        }
    }

    if (!base) {
        uk_set_err(err, err_cap, "mmap(%llu bytes, force_high=%d) failed: %s",
                   (unsigned long long)size, force_high, strerror(errno));
        return NULL;
    }

    if (((uintptr_t)base & (min_align - 1ULL)) != 0) {
        munmap(base, (size_t)size);
        uk_set_err(err, err_cap, "mmap returned unaligned base %p for align %llu",
                   (void *)base, (unsigned long long)min_align);
        return NULL;
    }

    if (force_high && (uintptr_t)base <= 0x100000000ULL) {
        munmap(base, (size_t)size);
        uk_set_err(err, err_cap, "failed to allocate Arena above 4 GiB (got %p)", (void *)base);
        return NULL;
    }

    /* Protect [0x00000 .. 0x10000) as PROT_NONE guard region */
    if (mprotect(base, prefix + 0x10000, PROT_NONE) != 0) {
        int e = errno;
        munmap(base, (size_t)size);
        uk_set_err(err, err_cap, "mprotect guard region failed: %s", strerror(e));
        return NULL;
    }
#endif

    uk_arena_t *a = (uk_arena_t *)calloc(1, sizeof(*a));
    if (!a) {
#ifdef _WIN32
        VirtualFree(base, 0, MEM_RELEASE);
#else
        munmap(base, (size_t)size);
#endif
        uk_set_err(err, err_cap, "out of memory allocating uk_arena_t");
        return NULL;
    }

    a->refcnt = 1;
    a->code_prefix = prefix;
    a->base = base + prefix;
    a->size = size - prefix;
    a->rw_start = 0x10000ULL;
    a->alignment = min_align;
    arena_register(a);
    return a;
}

uk_arena_t *uk_arena_alloc(uint64_t size, uint64_t min_align, int force_high, uint32_t flags,
                           char *err, uint64_t err_cap)
{
    if (flags & UK_CFG_FLAG_BPF_JIT) {
        size_t prefix = (flags & UK_CFG_FLAG_BPF_FAR_TEST) ? UK_BPF_FAR_PREFIX : UK_BPF_POOL_BYTES;
        uk_arena_t *a = arena_try_alloc(size, min_align, force_high, prefix, NULL, 0);
        if (a)
            return a;
    }
    return arena_try_alloc(size, min_align, force_high, 0, err, err_cap);
}

#endif

void uk_arena_ref(uk_arena_t *arena)
{
    if (arena)
        uk_a_inc_i32(&arena->refcnt);
}

void uk_arena_unref(uk_arena_t *arena)
{
    if (!arena)
        return;
    if (uk_a_dec_i32(&arena->refcnt) == 0) {
#ifdef UK_IOS
        uk_macho_discard(arena);
#endif
        arena_unregister(arena);
#ifdef UK_IOS
        uk_mutex_destroy(&arena->report_lock);
#else
        if (arena->base) {
#ifdef _WIN32
            VirtualFree(arena->base - arena->code_prefix, 0, MEM_RELEASE);
#else
            int status = munmap(arena->base - arena->code_prefix,
                                (size_t)arena->size + arena->code_prefix);
#ifdef UK_DPDK
            if (arena->dpdk)
                fprintf(stderr, "DPDK final arena_refs=0 munmap=%d\n", status);
#else
            (void)status;
#endif
#endif
        }
#endif
        free(arena);
    }
}

uk_arena_t *uk_arena_find_by_base(uint8_t *base)
{
    uk_arena_t *found = NULL;
    uk_rwlock_rdlock(&g_arena_lock);
    for (uk_arena_t *a = g_arena_head; a; a = a->next) {
        if (a->base == base) {
            found = a;
            break;
        }
    }
    uk_rwlock_rdunlock(&g_arena_lock);
    return found;
}

int uk_arena_find_by_rip(uint64_t rip, uint64_t *out_base, uint64_t *out_offset)
{
    int found = 0;
#ifdef _WIN32
    uk_rwlock_rdlock(&g_arena_lock);
#else
    /* Non-blocking lock so signal handler invocation never deadlocks */
    if (uk_rwlock_tryrdlock(&g_arena_lock) != 0)
        return 0;
#endif
    for (uk_arena_t *a = g_arena_head; a; a = a->next) {
        uint64_t base = (uint64_t)(uintptr_t)a->base;
        if (rip >= base && rip < base + a->size) {
            if (out_base)
                *out_base = base;
            if (out_offset)
                *out_offset = rip - base;
            found = 1;
            break;
        }
    }
    uk_rwlock_rdunlock(&g_arena_lock);
    return found;
}
