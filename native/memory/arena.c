/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"

#include <stdlib.h>

static SRWLOCK     g_arena_lock = SRWLOCK_INIT;
static uk_arena_t *g_arena_head = NULL;

static void arena_register(uk_arena_t *a)
{
    AcquireSRWLockExclusive(&g_arena_lock);
    a->next = g_arena_head;
    g_arena_head = a;
    ReleaseSRWLockExclusive(&g_arena_lock);
}

static void arena_unregister(uk_arena_t *a)
{
    AcquireSRWLockExclusive(&g_arena_lock);
    uk_arena_t **pp = &g_arena_head;
    while (*pp) {
        if (*pp == a) {
            *pp = a->next;
            break;
        }
        pp = &(*pp)->next;
    }
    ReleaseSRWLockExclusive(&g_arena_lock);
}

uk_arena_t *uk_arena_alloc(uint64_t size, uint64_t min_align, int force_high,
                           char *err, uint64_t err_cap)
{
    if (size < 0x40000ULL) {
        uk_set_err(err, err_cap, "arena size too small (%llu bytes)", (unsigned long long)size);
        return NULL;
    }
    if (size > UK_MAX_MEMORY_BYTES) {
        uk_set_err(err, err_cap, "arena size exceeds 4 GiB per-VM limit (%llu bytes)",
                   (unsigned long long)size);
        return NULL;
    }
    if (min_align < 65536ULL)
        min_align = 65536ULL;
    if ((min_align & (min_align - 1ULL)) != 0) {
        uk_set_err(err, err_cap, "arena alignment must be power of two (%llu)", (unsigned long long)min_align);
        return NULL;
    }
    /* Windows VirtualAlloc granularity is 64 KiB. Larger alignments will use VirtualAlloc2 in M1 if needed. */
    if (min_align > 65536ULL) {
        uk_set_err(err, err_cap, "arena alignment > 64 KiB not supported yet (%llu)", (unsigned long long)min_align);
        return NULL;
    }

    uint8_t *base = NULL;
    DWORD alloc_flags = MEM_RESERVE | MEM_COMMIT;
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
    if (!VirtualProtect(base, 0x10000, PAGE_NOACCESS, &old_prot)) {
        DWORD le = GetLastError();
        VirtualFree(base, 0, MEM_RELEASE);
        uk_set_err(err, err_cap, "VirtualProtect guard region failed: %lu", (unsigned long)le);
        return NULL;
    }

    uk_arena_t *a = (uk_arena_t *)calloc(1, sizeof(*a));
    if (!a) {
        VirtualFree(base, 0, MEM_RELEASE);
        uk_set_err(err, err_cap, "out of memory allocating uk_arena_t");
        return NULL;
    }

    a->refcnt = 1;
    a->base = base;
    a->size = size;
    a->rw_start = 0x10000ULL;
    a->alignment = min_align;
    arena_register(a);
    return a;
}

void uk_arena_ref(uk_arena_t *arena)
{
    if (arena)
        InterlockedIncrement(&arena->refcnt);
}

void uk_arena_unref(uk_arena_t *arena)
{
    if (!arena)
        return;
    if (InterlockedDecrement(&arena->refcnt) == 0) {
        arena_unregister(arena);
        if (arena->base)
            VirtualFree(arena->base, 0, MEM_RELEASE);
        free(arena);
    }
}

uk_arena_t *uk_arena_find_by_base(uint8_t *base)
{
    uk_arena_t *found = NULL;
    AcquireSRWLockShared(&g_arena_lock);
    for (uk_arena_t *a = g_arena_head; a; a = a->next) {
        if (a->base == base) {
            found = a;
            break;
        }
    }
    ReleaseSRWLockShared(&g_arena_lock);
    return found;
}

int uk_arena_find_by_rip(uint64_t rip, uint64_t *out_base, uint64_t *out_offset)
{
    int found = 0;
    AcquireSRWLockShared(&g_arena_lock);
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
    ReleaseSRWLockShared(&g_arena_lock);
    return found;
}
