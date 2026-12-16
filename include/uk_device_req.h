/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Shared structured device request definition used by both:
 *   - Layer 1: include/unkernel.h (Host <-> libunkernel)
 *   - Layer 2: include/uk_runtime_abi.h (libunkernel <-> vmlinux.elf)
 */
#pragma once

#ifdef __KERNEL__
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>
#endif

#if defined(__cplusplus)
#  define UK_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#  define UK_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#else
#  define UK_SA_CAT2(a, b) a##b
#  define UK_SA_CAT(a, b)  UK_SA_CAT2(a, b)
#  define UK_STATIC_ASSERT(cond, msg) typedef char UK_SA_CAT(uk_sa_, __LINE__)[(cond) ? 1 : -1]
#endif

#define UK_DEVICE_ABI_VERSION 1U
#define UK_DEVICE_MAX_ARGS    8U

typedef struct uk_device_req {
    uint32_t device_id;                  /* 1=blk, 2=net, 3=vsock, 4=fb, 5=input, 6=snd, 7=cam, ... */
    uint32_t op_id;                      /* Device-local operation ID */
    uint32_t argc;                       /* Valid argument count (0..UK_DEVICE_MAX_ARGS) */
    uint32_t flags;                      /* Reserved flags (must be 0) */
    uint64_t args[UK_DEVICE_MAX_ARGS];   /* Scalar values or guest physical offsets [0..ram_size) */
    int64_t  result;                     /* Host return value (-19 = -ENODEV) */
} uk_device_req_t;

UK_STATIC_ASSERT(sizeof(uk_device_req_t) == 88, "uk_device_req_t must be 88 bytes");
UK_STATIC_ASSERT(offsetof(uk_device_req_t, args) == 16, "uk_device_req_t.args offset");
UK_STATIC_ASSERT(offsetof(uk_device_req_t, result) == 80, "uk_device_req_t.result offset");
