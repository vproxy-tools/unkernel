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
static uint8_t *posix_mmap_aligned(void *hint, uint64_t size, uint64_t min_align,
                                   size_t align_offset)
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
    uintptr_t mask = (uintptr_t)min_align - 1U;
    uintptr_t aligned = ((raw + align_offset + mask) & ~mask) - align_offset;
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
                                   size_t prefix, size_t ram_offset, size_t ram_align,
                                   char *err, uint64_t err_cap)
{
    /* Reserve code and RAM together for relative calls. The prefix is
     * outside the GPA space and preserves the kernel alignment. */
    size += prefix;
    uint8_t *base = NULL;

#ifdef _WIN32
    (void)ram_offset;
    (void)ram_align;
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
    /* Align the RAM boundary, so even a 1 GiB page can immediately follow
     * the image. Both prefix and ram_offset are multiples of min_align. */
    size_t align = ram_align > min_align ? ram_align : min_align;
    size_t offset = ram_align ? prefix + ram_offset : 0;
    base = posix_mmap_aligned(NULL, size, align, offset);
    if (force_high && base && (uintptr_t)base <= 0x100000000ULL) {
        munmap(base, (size_t)size);
        base = NULL;
    }
    if (force_high && !base) {
        for (uint64_t hint = 0x0000000200000000ULL;
             hint < 0x0000010000000000ULL;
             hint += 0x0000000100000000ULL) {
            base = posix_mmap_aligned((void *)(uintptr_t)hint, size, align, offset);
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
    a->mapping_size = size;
    a->base = base + prefix;
    a->rw_start = 0x10000ULL;
    a->alignment = min_align;
    return a;
}

#ifdef __linux__
static int back_ram(uk_arena_t *a, size_t start, unsigned shift, int thp,
                    char *err, uint64_t err_cap)
{
    uint8_t *ram = a->base + start;
    size_t len = a->mapping_size - a->code_prefix - start;
    if (thp) {
        if (madvise(ram, len, MADV_HUGEPAGE)) {
            uk_set_err(err, err_cap, "MADV_HUGEPAGE for guest RAM failed: %s", strerror(errno));
            return -1;
        }
        fprintf(stderr, "Guest RAM THP requested offset=%zu bytes=%zu\n", start, len);
        return 0;
    }

    /* Replace only the untouched tail of our own reservation. Keep the
     * guard, JIT and every PT_LOAD on independently protectable pages. */
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_HUGETLB | (shift << MAP_HUGE_SHIFT);
    if (mmap(ram, len, PROT_READ | PROT_WRITE, flags, -1, 0) == MAP_FAILED) {
        int e = errno;
        const char *reason = e == EINVAL || e == ENODEV ? "page size unsupported by host" : strerror(e);
        uk_set_err(err, err_cap, "HugeTLB %u MiB x %zu for guest RAM failed: %s. "
                   "Check /sys/kernel/mm/hugepages/hugepages-%ukB/free_hugepages",
                   1U << (shift - 20), len >> shift, reason, 1U << (shift - 10));
        return -1;
    }
    fprintf(stderr, "Guest RAM HugeTLB page=%uMiB pages=%zu offset=%zu bytes=%zu\n",
            1U << (shift - 20), len >> shift, start, len);
    return 0;
}
#endif

uk_arena_t *uk_arena_alloc(const uk_config_t *cfg, uint64_t min_align, uint64_t image_end,
                           char *err, uint64_t err_cap)
{
    uint32_t flags = cfg->flags;
    int force_high = (flags & UK_CFG_FLAG_FORCE_HIGH_ARENA) != 0;
    size_t size = cfg->memory_bytes, start = 0, align = 0;
    if (min_align < 65536ULL)
        min_align = 65536ULL;
    if (min_align > (16ULL << 20) || (min_align & (min_align - 1))) {
        uk_set_err(err, err_cap, "invalid arena alignment (%llu)", (unsigned long long)min_align);
        return NULL;
    }
#ifdef __linux__
    unsigned shift = 0;
    switch (flags & UK_CFG_HUGEPAGE_MASK) {
    case 0: break;
    case UK_CFG_FLAG_THP:
    case UK_CFG_FLAG_HUGE_2M:   shift = 21; break;
    case UK_CFG_FLAG_HUGE_512M: shift = 29; break;
    case UK_CFG_FLAG_HUGE_1G:   shift = 30; break;
    default:
        uk_set_err(err, err_cap, "conflicting guest RAM huge page flags");
        return NULL;
    }
    if (shift) {
        align = (size_t)1 << shift;
        start = (image_end + min_align - 1) & ~(min_align - 1);
        if (start >= size) {
            uk_set_err(err, err_cap, "no guest RAM after the kernel image");
            return NULL;
        }
        if (!(flags & UK_CFG_FLAG_THP))
            size = start + ((size - start + align - 1) & ~(align - 1));
    }
#else
    (void)image_end;
#endif
    uk_arena_t *a = NULL;
    if (flags & UK_CFG_FLAG_BPF_JIT) {
        size_t prefix = (flags & UK_CFG_FLAG_BPF_FAR_TEST) ? UK_BPF_FAR_PREFIX : UK_BPF_POOL_BYTES;
        a = arena_try_alloc(size, min_align, force_high, prefix, start, align, NULL, 0);
    }
    if (!a)
        a = arena_try_alloc(size, min_align, force_high, 0, start, align, err, err_cap);
    if (!a)
        return NULL;
#ifdef __linux__
    if (shift && back_ram(a, start, shift, flags & UK_CFG_FLAG_THP, err, err_cap)) {
        uk_arena_unref(a);
        return NULL;
    }
#endif
    /* Keep the final page's padding out of GPA, DMA and retained slices. */
    a->size = cfg->memory_bytes;
    arena_register(a);
    return a;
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
            int status = munmap(arena->base - arena->code_prefix, arena->mapping_size);
#ifdef __linux__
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
