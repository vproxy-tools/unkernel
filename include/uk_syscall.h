/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "uk_syscall_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Keep the original read_only field and values. Old runtimes reject the
 * additional execution bit, so they cannot silently fall back to emulation. */
#define UK_FILE_EXPORT_READ_ONLY    1U
#define UK_FILE_EXPORT_NATIVE_EXEC  2U
#define UK_FILE_EXPORT_ROOTFS       4U /* embedded kwbox, Native-Only with NATIVE_EXEC */
#define UK_FILE_EXPORT_ROOTLESS_MAP 8U
#define UK_FILE_EXPORT_MASK (UK_FILE_EXPORT_READ_ONLY | UK_FILE_EXPORT_NATIVE_EXEC | \
                             UK_FILE_EXPORT_ROOTFS | UK_FILE_EXPORT_ROOTLESS_MAP)

typedef struct uk_file_export {
    uint64_t id;
    const char *host_path;
    uint32_t read_only; /* UK_FILE_EXPORT_* bitmask */
} uk_file_export_t;

typedef struct uk_syscall_env {
    uint32_t struct_size, groups, reserved;
    void (*raise_irq)(void *cookie, uint32_t mask);
    void *cookie;
    const uk_file_export_t *exports;
    uint32_t export_count;
} uk_syscall_env_t;

struct uk_file_target {
    uint32_t target_kind;
    uint64_t token, dir_token;
    const char *path;
    uint64_t path_len;
};

/* A successful READ/WRITE/READDIR submission transfers one reference to the host.
 * Keep only the data view and this pair. Call release(handle) exactly once
 * after the last native access, before publishing completion or confirming
 * cancellation, also on stop without delivery. Rejection transfers nothing.
 * Release must not reenter the provider. Except for registered rings,
 * all other views expire on return. */
struct uk_file_buffer {
    void *handle;
    void (*release)(void *handle);
};

/* Results use guest Linux errno. */
typedef struct uk_syscall_req {
    uint32_t size, group, op;
    uint64_t token, request_id;
    const void *input;
    void *output;
    uint64_t len;
    union {
        struct uk_socket_args socket;
        struct {
            struct uk_file_target target[2];
            uint64_t offset;
            uint32_t flags, mode, uid, gid;
            uint64_t limit, input_len;
        } file;
    } args;
    union {
        struct uk_file_buffer file_buffer;
        union {
            struct uk_socket_result socket;
            uint64_t reserved[8];
        } result;
    };
} uk_syscall_req_t;

typedef int64_t (*uk_syscall_fn)(void *ctx, uk_syscall_req_t *req);

/* ring binds an empty ring (head=tail, waiting=0, armed=1) in output.
 * The provider must stop accessing it before request_stop returns.
 * Subsequent calls carry no data and only signal newly available space
 * after producer backpressure. No callback retrieves completions. */
typedef struct uk_socket_syscalls {
    uint32_t struct_size;
    uk_syscall_fn create, accept, close, bind, listen, connect, getname;
    uk_syscall_fn shutdown, send, recv, readable_bytes, getopt, setopt, arm, ring;
} uk_socket_syscalls_t;

typedef struct uk_file_syscalls {
    uint32_t struct_size, export_count;
    const uk_file_export_t *exports;
    uk_syscall_fn open, create, close, read, write, truncate, fsync;
    uk_syscall_fn readdir, stat, readlink, access, chmod, chown;
    uk_syscall_fn mkdir, unlink, rename, chdir, getcwd, symlink, ring, cancel;
    uk_syscall_fn link, statfs, utimens;
} uk_file_syscalls_t;

/* The runtime copies the tables. Keep the implementation loaded for the
 * lifetime of all VM contexts and pending cleanup. attach copies env. */
typedef struct uk_syscall_table {
    uint32_t struct_size;
    int32_t (*attach)(const uk_syscall_env_t *env, void **out_ctx);
    void (*request_stop)(void *ctx);
    void (*detach)(void *ctx);
    const uk_socket_syscalls_t *socket;
    const uk_file_syscalls_t *file;
} uk_syscall_table_t;

UK_STATIC_ASSERT(sizeof(uk_file_export_t) == 24, "file export ABI");
UK_STATIC_ASSERT(sizeof(uk_syscall_env_t) == 48, "environment ABI");
UK_STATIC_ASSERT(sizeof(uk_syscall_req_t) == 240, "callback request ABI");
UK_STATIC_ASSERT(offsetof(uk_syscall_req_t, result) == 176, "callback result offset");
UK_STATIC_ASSERT(sizeof(uk_syscall_table_t) == 48, "system call table ABI");
UK_STATIC_ASSERT(sizeof(uk_socket_syscalls_t) == 128, "socket table ABI");
UK_STATIC_ASSERT(sizeof(uk_file_syscalls_t) == 208, "file table ABI");

#ifdef __cplusplus
}
#endif
