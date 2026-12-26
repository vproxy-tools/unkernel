/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "unkernel.h"
#include "uk_syscall.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Fill all built-in callbacks. The groups are immutable. Copy *out->file
 * to set exports before creation, or clear out->file to disable file I/O.
 * No VM resources are acquired. Returns -EINVAL for a null output. */
UK_API int32_t uk_host_syscalls_init_all(uk_syscall_table_t *out);
/* Initialize lifecycle callbacks only, for selective registration. */
UK_API int32_t uk_host_syscalls_init(uk_syscall_table_t *out, uint32_t size);
UK_API const uk_socket_syscalls_t *uk_host_socket_ops(void);
UK_API const uk_file_syscalls_t *uk_host_file_ops(void);

/* Host diagnostics only. Return the live socket count. A nonzero token
 * also checks that socket and its OS flags, returning a Linux error on failure. */
UK_API int32_t uk_host_socket_inspect(void *ctx, uint64_t token);
/* Library-wide, including detached contexts still reclaiming resources.
 * Diagnostic only. Keep the library loaded for the process lifetime. */
UK_API uint32_t uk_host_socket_contexts(void);
/* Atomic access for foreign-language ring probes. */
UK_API uint32_t uk_host_test_load(const uint32_t *word);
UK_API uint32_t uk_host_test_exchange(uint32_t *word, uint32_t value);
UK_API int32_t uk_host_socket_connect_count(void *ctx, uint64_t token);
/* 0 until initialized, 1 while running, or a negative startup error. */
UK_API int32_t uk_host_socket_monitor(void *ctx);
/* Completed startup attempts, including failed attempts. CREATE selects
 * the socket provider and ARM selects the event monitor. */
UK_API int32_t uk_host_socket_starts(void *ctx, uint32_t op);
UK_API int32_t uk_host_socket_fail_start(void *ctx, int32_t error);

/* File diagnostics. A nonzero test gate holds its own context reference.
 * After detach, only inspect and the final gate(ctx, 0) are valid with
 * that reference. Stopping does not release simulated blocked I/O. */
enum uk_host_file_metric {
    /* STARTS reports the peak simultaneous workers for this queue. */
    UK_FILE_STARTS, UK_FILE_QUEUED, UK_FILE_RUNNING, UK_FILE_DONE,
    UK_FILE_GATED, UK_FILE_FULL, UK_FILE_CANCELED, UK_FILE_DISCARDED,
    UK_FILE_EXPORT_HANDLES, UK_FILE_CAPACITY, UK_FILE_WORKER_LIMIT,
    UK_FILE_OUTSTANDING, UK_FILE_WORKERS, UK_FILE_OBJECTS, UK_FILE_CLOSING,
    UK_FILE_INFLIGHT, UK_FILE_EARLY_PACKETS, UK_FILE_CANCEL_IO, UK_FILE_PACKETS,
    /* Peak simultaneous I/O handle reservations in this VM, including
     * temporary handles and control slots. Also valid for sockets alone. */
    UK_FILE_HANDLE_PEAK,
    UK_FILE_BACKLOG, UK_FILE_CANCEL_LATE
};
enum uk_host_file_gate_stage {
    UK_FILE_RELEASE, UK_FILE_BEFORE_IO, UK_FILE_BEFORE_DELIVERY, UK_FILE_AFTER_SUBMISSION,
    UK_FILE_AFTER_APPEND, UK_FILE_BEFORE_CLOSE,
    /* Test only, before first submission. Simulate two available
     * workers and eight request slots for queue and cancellation tests. */
    UK_FILE_TEST_PRESSURE,
    /* Linux test only. Publish completions but delay the file IRQ. */
    UK_FILE_HOLD_IRQ
};
UK_API int32_t uk_host_file_gate(void *ctx, uint32_t mode);
UK_API int32_t uk_host_file_inspect(void *ctx, uint32_t metric);
UK_API int32_t uk_host_file_fail_start(void *ctx, int32_t error);
#ifdef _WIN32
UK_API int32_t uk_host_iocp_inspect(void *ctx, uint32_t metric);
UK_API int32_t uk_host_iocp_fail(void *ctx, uint32_t mask);
#endif

UK_API int64_t uk_host_socket_create(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_accept(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_close(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_bind(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_listen(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_connect(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_getname(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_shutdown(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_send(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_recv(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_readable_bytes(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_getopt(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_setopt(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_arm(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_socket_ring(void *ctx, uk_syscall_req_t *req);

UK_API int64_t uk_host_file_open(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_create(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_close(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_read(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_write(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_truncate(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_fsync(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_readdir(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_stat(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_readlink(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_access(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_chmod(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_chown(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_mkdir(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_unlink(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_symlink(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_rename(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_chdir(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_getcwd(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_ring(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_cancel(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_link(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_statfs(void *ctx, uk_syscall_req_t *req);
UK_API int64_t uk_host_file_utimens(void *ctx, uk_syscall_req_t *req);

#ifdef __cplusplus
}
#endif
