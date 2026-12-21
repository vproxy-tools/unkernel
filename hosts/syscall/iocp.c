/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "iocp.h"
#include "socket/afd.h"
#include "socket/internal.h"
#include "file/internal.h"
#include <stdlib.h>

enum { IOCP_JOIN = 1, IOCP_RELEASE };
enum { FAIL_PORT = 1, FAIL_FILE_ASSOCIATION = 2, FAIL_AFD_ASSOCIATION = 4 };

static void close_port(struct host_context *ctx)
{
    struct uk_iocp *io = ctx->iocp;
    CloseHandle(io->thread);
    CloseHandle(io->port);
    free(io);
    ctx->iocp = NULL;
}

/* Interrupt our consumer's alertable wait if posting a control packet
 * failed. The consumer reads failure and drains all remaining requests. */
static void CALLBACK interrupt_wait(ULONG_PTR arg)
{
    /* Queued before thread startup, this can run before consume(). */
    struct uk_iocp *io = (struct uk_iocp *)arg;
    io->interrupted = true;
}

int uk_iocp_wake(struct host_context *ctx)
{
    struct uk_iocp *io = ctx->iocp;
    if (!InterlockedExchange(&io->wake, 1) &&
        !PostQueuedCompletionStatus(io->port, 0, UK_IOCP_CONTROL, NULL)) {
        InterlockedExchange(&io->failure, (LONG)GetLastError());
        InterlockedExchange(&io->wake, 0);
        QueueUserAPC(interrupt_wait, io->thread, (ULONG_PTR)io);
        return -5;
    }
    return 0;
}

static DWORD WINAPI consume(void *arg)
{
    struct host_context *ctx = arg;
    struct uk_iocp *io = ctx->iocp;
    OVERLAPPED_ENTRY entries[32];
    for (;;) {
        ULONG count = 0, afd = 0;
        if (!io->interrupted &&
            !GetQueuedCompletionStatusEx(io->port, entries, ARRAYSIZE(entries),
                                         &count, INFINITE, TRUE)) {
            DWORD error = GetLastError();
            if (error != WAIT_IO_COMPLETION)
                InterlockedExchange(&io->failure, (LONG)error);
            count = 0;
        }
        io->interrupted = false;
        for (ULONG i = 0; i < count; i++) {
            switch (entries[i].lpCompletionKey) {
            case UK_IOCP_CONTROL:
                /* Clear before taking any state snapshots. A concurrent
                 * change either joins this batch or posts another wake. */
                InterlockedExchange(&io->wake, 0);
                break;
            case UK_IOCP_AFD:
                entries[afd++] = entries[i];
                break;
            case UK_IOCP_FILE:
                if (!uk_iocp_file_packet(ctx->files, &entries[i]))
                    InterlockedExchange(&io->failure, ERROR_INVALID_DATA);
                break;
            default:
                InterlockedExchange(&io->failure, ERROR_INVALID_DATA);
                break;
            }
        }
        LONG final = InterlockedCompareExchange(&io->final, 0, 0);
        bool stop = final || InterlockedCompareExchange(&io->stopping, 0, 0) != 0;
        DWORD failure = (DWORD)InterlockedCompareExchange(&io->failure, 0, 0);
        unsigned pending = uk_afd_batch(ctx, entries, afd, stop, failure);
        if (final && !pending) {
            if (final == IOCP_RELEASE) {
                /* The last owner handed us the context. Wait for the
                 * posting call to finish before releasing its storage. */
                host_lock(&ctx->iocp_lock);
                close_port(ctx);
                host_unlock(&ctx->iocp_lock);
                host_put(ctx);
            }
            return 0;
        }
        if (!stop) {
            if (ctx->files && file_take_irq(ctx))
                socket_notify_with(ctx, true);
            else
                socket_notify(ctx);
        }
    }
}

/* Only the network initializer and file workers take this lock on the
 * startup path. Publish a new port only after the first association and
 * thread creation succeed. A later failure must not disturb its users. */
int uk_iocp_associate(struct host_context *ctx, HANDLE handle, enum uk_iocp_key key)
{
    host_lock(&ctx->iocp_lock);
    int rc = -5;
    DWORD error = ERROR_GEN_FAILURE;
    struct uk_iocp *io = ctx->iocp;
    if (host_stopping(ctx)) {
        rc = -108;
        goto out;
    }
    if (!io) {
        io = calloc(1, sizeof(*io));
        if (!io) {
            rc = -12;
            goto out;
        }
        if (ctx->iocp_fail & FAIL_PORT)
            goto out;
        io->port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        if (!io->port) {
            error = GetLastError();
            goto out;
        }
    }
    if ((ctx->iocp_fail & (key == UK_IOCP_FILE ? FAIL_FILE_ASSOCIATION : FAIL_AFD_ASSOCIATION)) ||
        InterlockedCompareExchange(&io->failure, 0, 0))
        goto out;
    if (!CreateIoCompletionPort(handle, io->port, (ULONG_PTR)key, 0)) {
        error = GetLastError();
        goto out;
    }
    if (key == UK_IOCP_AFD && ctx->fail_start) {
        error = ERROR_NOT_ENOUGH_MEMORY;
        rc = ctx->fail_start;
        goto out;
    }
    if (!ctx->iocp) {
        ctx->iocp = io;
        io->thread = CreateThread(NULL, 0, consume, ctx, 0, NULL);
        if (!io->thread) {
            error = GetLastError();
            ctx->iocp = NULL;
            rc = -12;
            goto out;
        }
        ++ctx->iocp_starts;
    }
    if (key == UK_IOCP_FILE)
        ++ctx->iocp_files;
    rc = 0;
out:
    if (rc && key == UK_IOCP_AFD)
        ctx->monitor_error = error;
    if (io && !ctx->iocp) {
        if (io->port)
            CloseHandle(io->port);
        free(io);
    }
    host_unlock(&ctx->iocp_lock);
    return rc;
}

void uk_iocp_stop(struct host_context *ctx)
{
    if (!InterlockedExchange(&ctx->iocp->stopping, 1))
        uk_iocp_wake(ctx);
}

void uk_iocp_join(struct host_context *ctx)
{
    struct uk_iocp *io = ctx->iocp;
    InterlockedExchange(&io->final, IOCP_JOIN);
    uk_iocp_wake(ctx);
    WaitForSingleObject(io->thread, INFINITE);
    close_port(ctx);
}

/* From the last host_put only. No worker can still be starting a port.
 * A file-enabled VM must never join an I/O thread on the calling vCPU. */
bool uk_iocp_destroy(struct host_context *ctx)
{
    if (!ctx->iocp)
        return false;
    host_retain(ctx);
    host_lock(&ctx->iocp_lock);
    InterlockedExchange(&ctx->iocp->final, IOCP_RELEASE);
    uk_iocp_wake(ctx);
    host_unlock(&ctx->iocp_lock);
    return true;
}

int32_t uk_host_iocp_inspect(void *opaque, uint32_t metric)
{
    struct host_context *ctx = opaque;
    if (!ctx || metric > 4)
        return -22;
    if (metric >= 3) {
        host_lock(&ctx->socket_lock);
        int active = metric == 3 ? ctx->monitor != NULL :
                     ctx->provider_state != -115 && ctx->winsock;
        host_unlock(&ctx->socket_lock);
        return active;
    }
    host_lock(&ctx->iocp_lock);
    int32_t value = metric == 0 ? (int32_t)ctx->iocp_starts :
                    metric == 1 ? (int32_t)ctx->iocp_files : ctx->iocp != NULL;
    host_unlock(&ctx->iocp_lock);
    return value;
}

int32_t uk_host_iocp_fail(void *opaque, uint32_t mask)
{
    struct host_context *ctx = opaque;
    if (!ctx || mask > 7)
        return -22;
    host_lock(&ctx->iocp_lock);
    ctx->iocp_fail = mask;
    host_unlock(&ctx->iocp_lock);
    return 0;
}
