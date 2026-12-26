/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include "native.h"
#ifdef _WIN32
#include "iocp.h"
#endif
#include <stdlib.h>
#include <string.h>

/* Chaining lets a reserved CLOSE enter the request index even if a
 * resize fails. The live list is independent of peak bucket capacity. */
static struct host_node **chain(struct host_map *map, uint64_t key)
{
    key ^= key >> 33;
    key *= UINT64_C(0xff51afd7ed558ccd);
    size_t i = (size_t)(key ^ (key >> 33)) & map->mask;
    return map->buckets ? &map->buckets[i] : &map->single;
}

void *host_find(struct host_map *map, uint64_t key)
{
    for (struct host_node *n = *chain(map, key); n; n = n->chain)
        if (n->key == key)
            return n;
    return NULL;
}

void host_insert(struct host_map *map, struct host_node *node, uint64_t key)
{
    if (map->count > map->mask && !(map->count & (map->count - 1)) &&
        map->count <= SIZE_MAX / (2 * sizeof(*map->buckets))) {
        size_t size = map->count * 2;
        struct host_node **buckets = calloc(size, sizeof(*buckets));
        if (buckets) {
            free(map->buckets);
            map->single = NULL;
            map->buckets = buckets;
            map->mask = size - 1;
            for (struct host_node *n = map->first; n; n = n->next) {
                struct host_node **head = chain(map, n->key);
                n->chain = *head;
                *head = n;
            }
        }
    }
    struct host_node **head = chain(map, key);
    *node = (struct host_node){key, *head, map->first, &map->first};
    if (node->next)
        node->next->back = &node->next;
    *head = map->first = node;
    ++map->count;
}

void host_remove(struct host_map *map, struct host_node *node)
{
    struct host_node **it = chain(map, node->key);
    while (*it != node)
        it = &(*it)->chain;
    *it = node->chain;
    *node->back = node->next;
    if (node->next)
        node->next->back = node->back;
    --map->count;
}

/* Library-wide unique tokens reject stale and cross-VM references. Zero
 * and UINT64_MAX are reserved by the ABI. Counts are diagnostic only. */
static host_mutex_t context_lock = HOST_MUTEX_INIT;
static unsigned contexts;
static uint64_t next_token = 1;

int host_reserve(struct host_context *ctx, unsigned count, uint64_t *token)
{
    host_lock(&context_lock);
    int error = 0;
    if (ctx->stopping)
        error = -108;
    else if (next_token == UINT64_MAX)
        error = -75;
    else {
        ctx->handles += count;
        uint64_t used = ctx->handles;
        if (ctx->env.groups & UK_SYSCALL_SOCKET)
            used += 2;
#ifdef _WIN32
        else
            ++used;
#endif
        if (used > ctx->handle_peak)
            ctx->handle_peak = used;
        *token = next_token++;
    }
    host_unlock(&context_lock);
    return error;
}

int32_t host_handle_peak(struct host_context *ctx)
{
    host_lock(&context_lock);
    uint64_t peak = ctx->handle_peak;
    host_unlock(&context_lock);
    return peak > INT32_MAX ? INT32_MAX : (int32_t)peak;
}

void host_release(struct host_context *ctx, unsigned count)
{
    host_lock(&context_lock);
    ctx->handles -= count;
    host_unlock(&context_lock);
}

bool host_publish_monitor(struct host_context *ctx)
{
    host_lock(&context_lock);
    ctx->monitor_running = !ctx->stopping;
    bool running = ctx->monitor_running;
    host_unlock(&context_lock);
    return running;
}

static int32_t attach(const uk_syscall_env_t *env, void **out)
{
    if (!out || !env || env->struct_size != sizeof(*env) || !env->raise_irq ||
        env->reserved || !env->groups || (env->groups & ~(UK_SYSCALL_SOCKET | UK_SYSCALL_FILE)))
        return -22;
    struct host_context *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return -12;
    if (host_mutex_init(&ctx->socket_lock)) {
        free(ctx);
        return -12;
    }
#ifdef _WIN32
    InitializeConditionVariable(&ctx->changed);
#else
    if (pthread_cond_init(&ctx->changed, NULL)) {
        host_mutex_destroy(&ctx->socket_lock);
        free(ctx);
        return -12;
    }
#endif
    ctx->env = *env;
    ctx->refs = 1;
    if (env->groups & UK_SYSCALL_FILE) {
        int rc = host_file_attach(ctx);
        if (rc) {
#ifndef _WIN32
            pthread_cond_destroy(&ctx->changed);
#endif
            host_mutex_destroy(&ctx->socket_lock);
            free(ctx);
            return rc;
        }
    }
    host_lock(&context_lock);
    ++contexts;
    host_unlock(&context_lock);
    *out = ctx;
    return 0;
}

uint32_t uk_host_test_load(const uint32_t *word)
{
    return host_ring_load(word);
}

uint32_t uk_host_test_exchange(uint32_t *word, uint32_t value)
{
    return host_ring_exchange(word, value);
}

uint32_t uk_host_socket_contexts(void)
{
    host_lock(&context_lock);
    uint32_t count = contexts;
    host_unlock(&context_lock);
    return count;
}

bool host_stopping(struct host_context *ctx)
{
    host_lock(&context_lock);
    bool stopping = ctx->stopping;
    host_unlock(&context_lock);
    return stopping;
}

static void request_stop(void *opaque)
{
    struct host_context *ctx = opaque;
    host_lock(&context_lock);
    bool wake = ctx->monitor_running && !ctx->stopping;
    ctx->stopping = true;
    host_unlock(&context_lock);
    /* Synchronize with the last ring writer, including file-only VMs
     * sharing the notification path. OS cleanup may outlive the arena. */
    host_lock(&ctx->socket_lock);
    ctx->socket_ring = NULL;
    host_unlock(&ctx->socket_lock);
    host_file_stop(ctx);
    if (wake)
        host_socket_stop(ctx);
}

/* File workers retain the shared context across detach. Neither
 * side needs to wait for the other's OS requests before cleaning up. */
void host_retain(struct host_context *ctx)
{
    host_lock(&context_lock);
    ++ctx->refs;
    host_unlock(&context_lock);
}

void host_put(struct host_context *ctx)
{
    host_lock(&context_lock);
    unsigned refs = --ctx->refs;
    host_unlock(&context_lock);
    if (refs)
        return;
#ifdef _WIN32
    if (uk_iocp_destroy(ctx))
        return; /* The completion thread now owns final cleanup. */
#endif
    host_file_destroy(ctx);
#ifndef _WIN32
    pthread_cond_destroy(&ctx->changed);
#endif
    host_mutex_destroy(&ctx->socket_lock);
    free(ctx);
    host_lock(&context_lock);
    --contexts;
    host_unlock(&context_lock);
}

void host_destroy(struct host_context *ctx)
{
    ctx->env.raise_irq = NULL;
    ctx->env.cookie = NULL;
    host_socket_cleanup(ctx);
    host_put(ctx);
}

static void detach(void *opaque)
{
    struct host_context *ctx = opaque;
    request_stop(ctx);
    if (!host_socket_detach(ctx))
        host_destroy(ctx);
}

int32_t uk_host_syscalls_init(uk_syscall_table_t *out, uint32_t size)
{
    if (!out || size != sizeof(*out))
        return -22;
    *out = (uk_syscall_table_t){
        .struct_size = sizeof(*out),
        .attach = attach, .request_stop = request_stop, .detach = detach
    };
    return 0;
}

int32_t uk_host_syscalls_init_all(uk_syscall_table_t *out)
{
    int32_t rc = uk_host_syscalls_init(out, sizeof(*out));
    if (rc)
        return rc;
    out->socket = uk_host_socket_ops();
    out->file = uk_host_file_ops();
    return 0;
}

int uk_host_native_provider(const uk_syscall_table_t *table)
{
#ifdef __linux__
    if (!table || table->struct_size != sizeof(*table) || table->attach != attach ||
        table->request_stop != request_stop || table->detach != detach ||
        !table->file || table->file->struct_size != sizeof(*table->file))
        return 0;
    /* The runtime copies the group and fills its exports. Require the
     * built-in callbacks before interpreting its opaque context or tokens. */
    uk_file_syscalls_t expected = *uk_host_file_ops();
    expected.exports = table->file->exports;
    expected.export_count = table->file->export_count;
    return !memcmp(table->file, &expected, sizeof(expected));
#else
    (void)table;
    return 0;
#endif
}

const uk_socket_syscalls_t *uk_host_socket_ops(void)
{
    static const uk_socket_syscalls_t ops = {
        .struct_size = sizeof(ops),
        .create = uk_host_socket_create,
        .accept = uk_host_socket_accept,
        .close = uk_host_socket_close,
        .bind = uk_host_socket_bind,
        .listen = uk_host_socket_listen,
        .connect = uk_host_socket_connect,
        .getname = uk_host_socket_getname,
        .shutdown = uk_host_socket_shutdown,
        .send = uk_host_socket_send,
        .recv = uk_host_socket_recv,
        .readable_bytes = uk_host_socket_readable_bytes,
        .getopt = uk_host_socket_getopt,
        .setopt = uk_host_socket_setopt,
        .arm = uk_host_socket_arm,
        .ring = uk_host_socket_ring,
    };
    return &ops;
}

const uk_file_syscalls_t *uk_host_file_ops(void)
{
    static const uk_file_syscalls_t ops = {
        .struct_size = sizeof(ops),
        .open = uk_host_file_open,
        .create = uk_host_file_create,
        .close = uk_host_file_close,
        .read = uk_host_file_read,
        .write = uk_host_file_write,
        .truncate = uk_host_file_truncate,
        .fsync = uk_host_file_fsync,
        .readdir = uk_host_file_readdir,
        .stat = uk_host_file_stat,
        .readlink = uk_host_file_readlink,
        .access = uk_host_file_access,
        .chmod = uk_host_file_chmod,
        .chown = uk_host_file_chown,
        .mkdir = uk_host_file_mkdir,
        .unlink = uk_host_file_unlink,
        .rename = uk_host_file_rename,
        .symlink = uk_host_file_symlink,
        .chdir = uk_host_file_chdir,
        .getcwd = uk_host_file_getcwd,
        .ring = uk_host_file_ring,
        .cancel = uk_host_file_cancel,
        .link = uk_host_file_link,
        .statfs = uk_host_file_statfs,
        .utimens = uk_host_file_utimens,
    };
    return &ops;
}
