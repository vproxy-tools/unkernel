/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include <linux/types.h>

/* One UKN_DATA_SIZE frame. Only the host dereferences application pointers.
 * Input holds the attr followed by up to two objects (key/value or
 * instructions/license). Output follows the header, reusing the same
 * space for the verifier log, object info, value or next key.
 */
struct ukn_bpf {
    __u32 layout, size;
    __u32 first, second;
    __u32 output, log_true_size;
    __u64 attr[32];
    __u8 bytes[];
};

#define UKN_BPF_BYTES (UKN_DATA_SIZE - sizeof(struct ukn_bpf))
