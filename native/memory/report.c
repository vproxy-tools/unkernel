/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include <errno.h>
#include <mach/mach.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

/* A failed replacement need not preserve the old mapping. Never resume
 * Linux with a hole, even if only part of the batch has been processed. */
static int still_writable(void *ptr, size_t len)
{
    vm_address_t pos = (vm_address_t)ptr;
    while (len) {
        vm_address_t start = pos;
        vm_size_t bytes;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t n = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &start, &bytes, VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &n, &object);
        if (object)
            mach_port_deallocate(mach_task_self(), object);
        if (kr || start > pos || pos - start >= bytes ||
            info.protection != (VM_PROT_READ | VM_PROT_WRITE))
            return 0;
        bytes -= pos - start;
        if (bytes >= len)
            return 1;
        pos += bytes;
        len -= bytes;
    }
    return 1;
}

static int replace(uk_arena_t *a, uint8_t *p, size_t len)
{
#ifdef UK_TEST_REPORT
    if (a->observe)
        return 0;
    if (a->inject == 2 && !a->injected) {
        a->injected = 1;
        /* Lose the mapping and force mmap to fail on an invalid fd. */
        if (mprotect(p, len, PROT_NONE) || mmap(p, len, PROT_READ | PROT_WRITE,
                MAP_FIXED | MAP_PRIVATE, -1, 0) != MAP_FAILED)
            __builtin_trap();
        goto failed;
    }
#endif
    if (mmap(p, len, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0) != p) {
#ifdef UK_TEST_REPORT
failed:
#endif
        if (!still_writable(p, len))
            uk_a_xchg_i32(&a->mapping_lost, 1);
        return -EIO;
    }
    a->remapped += len;
#ifdef UK_TEST_REPORT
    while (len) {
        char bits[256];
        size_t pages = len / a->alignment;
        if (pages > sizeof(bits))
            pages = sizeof(bits);
        size_t bytes = pages * a->alignment;
        if (mincore(p, bytes, bits))
            __builtin_trap();
        for (size_t i = 0; i < pages; ++i)
            if (bits[i] & MINCORE_INCORE)
                __builtin_trap();
        p += bytes;
        len -= bytes;
    }
    if (a->inject == 1 && !a->injected) {
        a->injected = 1;
        return -EIO;
    }
#endif
    return 0;
}

/* The Linux reporter holds isolated buddy blocks until this function
 * returns. Serialize host view acquisition with both phases of the batch. */
int uk_report_free(uk_arena_t *a, uint64_t vec, uint64_t count, uint64_t req)
{
    struct uk_free_range ranges[UK_REPORT_MAX];
    if (!a->report_start || !count || count > UK_REPORT_MAX ||
        vec < a->rw_start || vec > a->size || count * sizeof(*ranges) > a->size - vec)
        return -EINVAL;
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    uk_mutex_lock(&a->report_lock);
    int rc = -EINVAL;
    if (uk_a_load_i32(&a->mapping_lost))
        goto out;
    memcpy(ranges, a->base + vec, count * sizeof(*ranges));
    for (size_t i = 0; i < count; ++i) {
        uint64_t g = ranges[i].gpa, len = ranges[i].bytes;
        if (!len || (g | len) % a->alignment || g < a->report_start ||
            g > a->size || len > a->size - g)
            goto out;
        uint64_t end = g + len;
        if ((g < vec + count * sizeof(*ranges) && vec < end) ||
            (g < req + sizeof(struct uk_yield_req) && req < end))
            goto out;
        for (size_t j = 0; j < i; ++j)
            if (g < ranges[j].gpa + ranges[j].bytes && ranges[j].gpa < end)
                goto out;
        for (struct uk_view *v = a->views; v; v = v->next)
            if (g < v->end && v->start < end)
                goto out;
    }
    a->batches++;
    for (size_t i = 0; i < count; ++i) {
        rc = replace(a, a->base + ranges[i].gpa, ranges[i].bytes);
        if (rc)
            break;
    }
out:
    a->report_ns += clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start;
    uk_mutex_unlock(&a->report_lock);
    return rc;
}
