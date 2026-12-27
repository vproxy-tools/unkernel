/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "uk_syscall.h"

/* Private runtime interface. Keep the attached context alive for the call.
 * The caller owns the returned CLOEXEC fd (>= 3). Errors are negative errno. */
int uk_host_native_provider(const uk_syscall_table_t *table);
int uk_host_native_exec_fd(const uk_syscall_table_t *table, void *ctx, uint64_t token);
int uk_host_native_resolve_fd(const uk_syscall_table_t *table, void *ctx, uint64_t token);
int uk_host_native_mmap_fd(const uk_syscall_table_t *table, void *ctx, uint64_t token,
                           int require_exec, int shared_write);
int uk_host_native_export_dir_fd(const uk_syscall_table_t *table, void *ctx, uint64_t export_id);

#ifdef __linux__
/* Private extension for the built-in provider, submitted via its file queue. */
int64_t uk_host_file_ipc(void *ctx, uk_syscall_req_t *req);
int64_t uk_host_file_fallocate(void *ctx, uk_syscall_req_t *req);
#endif
