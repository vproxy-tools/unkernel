/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UK_HOST_H
#define UK_HOST_H
#include <stdint.h>

/* All calls can block. Stop closes outstanding sessions and consumes the VM,
 * returning 0 for poweroff, 2 for guest reboot, or -1 on failure.
 * close_pty also interrupts read. Handles are process-local, zero on failure.
 * wait observes VM exit and cancels pending opens (open_pty returns UINT64_MAX). */
typedef struct {
    uint32_t version;
    uint64_t (*start)(const char *resources, const char *disk, uint32_t ram_mib, uint32_t cpus);
    int (*stop)(uint64_t vm);
    uint64_t (*open_pty)(uint64_t vm, uint16_t rows, uint16_t cols);
    int (*read)(uint64_t pty, void *bytes, int size);
    int (*write)(uint64_t pty, const void *bytes, int size);
    int (*resize)(uint64_t pty, uint16_t rows, uint16_t cols);
    void (*close_pty)(uint64_t pty);
    int (*check)(const char *resources, const char *test_disk, const char *mode);
    void (*wait)(uint64_t vm);
} UKHostAPI;

const UKHostAPI *uk_ios_api(void);
#endif
