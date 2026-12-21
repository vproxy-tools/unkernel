/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define WIN32_NO_STATUS
#include "internal.h"
#include "afd.h"
#include "../iocp.h"
#include <mswsock.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winternl.h>
#include <stdlib.h>
#include <string.h>

/* Single-endpoint IOCTL_AFD_POLL layout, private to this backend. */
#define IOCTL_AFD_POLL 0x12024U
enum {
    AFD_RECEIVE = 1, AFD_SEND = 4, AFD_DISCONNECT = 8, AFD_ABORT = 16,
    AFD_LOCAL_CLOSE = 32, AFD_ACCEPT = 128, AFD_CONNECT_FAIL = 256
};

struct afd_poll {
    LARGE_INTEGER timeout;
    ULONG count, exclusive;
    SOCKET base;
    ULONG events;
    NTSTATUS status;
};

/* The IOCP ApcContext points here. Cancellation uses &iosb instead.
 * A slot stays pinned from submission through dequeue, even on success
 * before NtDeviceIoControlFile returns or a racing close. */
struct afd_request {
    uint64_t token, version;
    ULONG events;
    IO_STATUS_BLOCK iosb;
    struct afd_poll poll;
};

struct afd_slot {
    struct afd_request req;
    struct afd_slot *next, **back;
    SOCKET base;
    uint64_t version;
    ULONG want;
    bool pending, cancelling, failed;
};

struct afd_monitor {
    HANDLE device;
    NTSTATUS (NTAPI *open)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                           PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    NTSTATUS (NTAPI *poll)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
                           ULONG, PVOID, ULONG, PVOID, ULONG);
    NTSTATUS (NTAPI *cancel)(HANDLE, PIO_STATUS_BLOCK, PIO_STATUS_BLOCK);
    struct afd_slot *changed;
    bool failed, stopping;
    unsigned pending;
};

static int open_device(struct host_context *ctx, struct afd_monitor *m)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    FARPROC open = GetProcAddress(nt, "NtCreateFile");
    FARPROC poll = GetProcAddress(nt, "NtDeviceIoControlFile");
    FARPROC cancel = GetProcAddress(nt, "NtCancelIoFileEx");
    if (!open || !poll || !cancel) {
        ctx->monitor_error = ERROR_PROC_NOT_FOUND;
        return -95;
    }
    memcpy(&m->open, &open, sizeof(open));
    memcpy(&m->poll, &poll, sizeof(poll));
    memcpy(&m->cancel, &cancel, sizeof(cancel));

    WCHAR path[] = L"\\Device\\Afd\\Unkernel";
    UNICODE_STRING name = { sizeof(path) - sizeof(WCHAR), sizeof(path), path };
    OBJECT_ATTRIBUTES attrs;
    IO_STATUS_BLOCK iosb;
    InitializeObjectAttributes(&attrs, &name, 0, NULL, NULL);
    NTSTATUS status = m->open(&m->device, SYNCHRONIZE, &attrs, &iosb, NULL, 0,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0);
    if (!NT_SUCCESS(status)) {
        ctx->monitor_error = (DWORD)status;
        return -95;
    }
    return 0;
}

int monitor_start(struct host_context *ctx)
{
    struct afd_monitor *m = calloc(1, sizeof(*m));
    if (!m)
        return -12;
    int rc = open_device(ctx, m);
    if (!rc)
        rc = uk_iocp_associate(ctx, m->device, UK_IOCP_AFD);
    if (rc) {
        if (m->device)
            CloseHandle(m->device);
        free(m);
        return rc;
    }
    host_lock(&ctx->socket_lock);
    ctx->monitor = m;
    host_unlock(&ctx->socket_lock);
    return 0;
}

static SOCKET provider_handle(SOCKET fd, DWORD op)
{
    SOCKET result = INVALID_SOCKET;
    DWORD size;
    if (WSAIoctl(fd, op, NULL, 0, &result, sizeof(result), &size, NULL, NULL) ||
        size != sizeof(result))
        return INVALID_SOCKET;
    return result;
}

/* All handles found in the provider chain are borrowed from the socket. */
static int base_socket(struct host_context *ctx, SOCKET fd, SOCKET *out)
{
    SOCKET seen[8];
    for (unsigned i = 0; i < ARRAYSIZE(seen); i++) {
        for (unsigned j = 0; j < i; j++)
            if (seen[j] == fd)
                return -95;
        seen[i] = fd;
        *out = provider_handle(fd, SIO_BASE_HANDLE);
        if (*out != INVALID_SOCKET)
            return 0;
        ctx->monitor_error = (DWORD)WSAGetLastError();
        fd = provider_handle(fd, SIO_BSP_HANDLE_POLL);
        if (fd == INVALID_SOCKET)
            return -95;
    }
    return -95;
}

/* Serialized with completion by socket_lock. Leave success, pending,
 * informational and warning completions to IOCP. Only immediate error
 * severity rejects the operation without a completion packet. */
static int submit(struct host_context *ctx, struct afd_slot *slot)
{
    struct afd_monitor *m = ctx->monitor;
    struct afd_request *r = &slot->req;
    r->version = slot->version;
    r->events = slot->want;
    r->poll = (struct afd_poll){ .count = 1, .base = slot->base, .events = r->events };
    r->poll.timeout.QuadPart = INT64_MAX;
    r->iosb.Status = STATUS_PENDING;
    slot->pending = true;
    m->pending++;
    NTSTATUS status = m->poll(m->device, NULL, NULL, r, &r->iosb, IOCTL_AFD_POLL,
                              &r->poll, sizeof(r->poll), &r->poll, sizeof(r->poll));
    if (NT_SUCCESS(status))
        return 0;
    ctx->monitor_error = (DWORD)status;
    if (NT_ERROR(status)) {
        slot->pending = false;
        m->pending--;
    }
    return -5;
}

/* Only the IOCP consumer takes work off this list. Closing a socket
 * with no outstanding packet may unlink its change synchronously. */
static void schedule_slot(struct afd_monitor *m, struct afd_slot *slot)
{
    if (slot->back)
        return;
    slot->back = &m->changed;
    slot->next = m->changed;
    if (slot->next)
        slot->next->back = &slot->next;
    m->changed = slot;
}

static void unlink_slot(struct afd_slot *slot)
{
    if (slot->back) {
        *slot->back = slot->next;
        if (slot->next)
            slot->next->back = slot->back;
        slot->back = NULL;
        slot->next = NULL;
    }
}

int monitor_update(struct host_context *ctx, struct host_socket *s, uint32_t want)
{
    if (host_stopping(ctx))
        return -108;
    if (InterlockedCompareExchange(&ctx->iocp->failure, 0, 0))
        return -5;
    struct afd_monitor *m = ctx->monitor;
    if (!s->afd) {
        s->afd = calloc(1, sizeof(*s->afd));
        if (!s->afd)
            return -12;
    }
    struct afd_slot *slot = s->afd;
    ULONG events = AFD_LOCAL_CLOSE | AFD_ABORT;
    if (s->stream && s->state == TCP_CONNECTING) {
        events |= AFD_CONNECT_FAIL | AFD_SEND;
    } else if (s->stream && s->state == TCP_LISTENING) {
        if (want & UK_SOCKET_IN)
            events |= AFD_ACCEPT;
    } else if (s->stream && (s->state != TCP_CONNECTED || s->reset)) {
        /* First ARM validates the provider before a connect is possible. */
        events = AFD_LOCAL_CLOSE;
    } else {
        if (want & UK_SOCKET_IN)
            events |= AFD_RECEIVE;
        if (want & UK_SOCKET_OUT)
            events |= AFD_SEND;
        if (s->stream && (want & UK_SOCKET_RDHUP))
            events |= AFD_DISCONNECT;
    }
    if (slot->req.token != s->token) {
        /* First ARM must report the actual submission result. Subsequent
         * changes are coalesced and applied by the consumer. */
        if (slot->pending)
            return -5;
        *slot = (struct afd_slot){ .want = events, .version = 1 };
        int rc = base_socket(ctx, s->fd, &slot->base);
        if (rc)
            return rc;
        slot->req.token = s->token;
        rc = submit(ctx, slot);
        if (rc)
            slot->failed = true;
        return rc;
    }
    if (slot->failed)
        return -5;
    if (slot->want == events)
        return 0;
    slot->want = events;
    slot->version++;
    schedule_slot(m, slot);
    return uk_iocp_wake(ctx);
}

int monitor_remove(struct host_context *ctx, struct host_socket *s)
{
    struct afd_monitor *m = ctx->monitor;
    if (!m)
        return 0;
    struct afd_slot *slot = s->afd;
    if (!slot)
        return 0;
    if (!slot->pending) {
        unlink_slot(slot);
        return 0;
    }
    schedule_slot(m, slot);
    uk_iocp_wake(ctx);
    return UK_SOCKET_CLOSE_PENDING;
}

/* SO_ERROR is authoritative. Preserve the AFD result for providers which
 * report a failed connect without leaving a Winsock error. */
static int connect_error(NTSTATUS status)
{
    switch (status) {
    case STATUS_ACCESS_DENIED:
    case STATUS_NETWORK_ACCESS_DENIED: return 13;
    case STATUS_ADDRESS_ALREADY_EXISTS: return 98;
    case STATUS_NETWORK_UNREACHABLE: return 101;
    case STATUS_CONNECTION_ABORTED: return 103;
    case STATUS_CONNECTION_RESET: return 104;
    case STATUS_IO_TIMEOUT: return 110;
    case STATUS_CONNECTION_REFUSED: return 111;
    case STATUS_HOST_DOWN: return 112;
    case STATUS_HOST_UNREACHABLE: return 113;
    default: return 5;
    }
}

static void complete(struct host_context *ctx, OVERLAPPED_ENTRY *packet, bool stop)
{
    struct afd_monitor *m = ctx->monitor;
    struct afd_request *r = (void *)packet->lpOverlapped;
    struct afd_slot *slot = CONTAINING_RECORD(r, struct afd_slot, req);
    struct host_socket *s = socket_lookup(ctx, r->token);
    slot->pending = slot->cancelling = false;
    m->pending--;
    schedule_slot(m, slot);
    if (!s || stop || s->closing || slot->failed)
        return;
    /* A stale packet cannot assert an edge. Resample the current state
     * before rearming to catch arrivals during the cancellation window. */
    if (r->version != slot->version || r->iosb.Status == STATUS_CANCELLED) {
        socket_ready(ctx, s, 0);
        return;
    }
    struct afd_poll *p = &r->poll;
    ULONG events = p->events & r->events;
    /* Winsock can return SEND alone on a datagram socket's first
     * connect/send even for a read-only poll. Recheck the actual queue
     * and rearm without asserting a write edge or failing the socket. */
    bool extra_send = !s->stream && p->events == AFD_SEND;
    bool failed = s->stream && (events & (AFD_CONNECT_FAIL | AFD_ABORT));
    if (!NT_SUCCESS(r->iosb.Status) || p->count != 1 || p->base != slot->base ||
        (!NT_SUCCESS(p->status) && !failed) || (!events && !extra_send) ||
        (events & AFD_LOCAL_CLOSE)) {
        ctx->monitor_error = !NT_SUCCESS(r->iosb.Status) ? (DWORD)r->iosb.Status :
                             !NT_SUCCESS(p->status) ? (DWORD)p->status : ERROR_INVALID_DATA;
        slot->failed = true;
        socket_fault(ctx, s, -5);
        return;
    }
    uint32_t mask = 0;
    if (events & (AFD_RECEIVE | AFD_ACCEPT))
        mask |= UK_SOCKET_IN;
    if (events & AFD_SEND)
        mask |= UK_SOCKET_OUT;
    if (failed && s->state == TCP_CONNECTING) {
        s->connect_error_hint = connect_error(p->status);
        mask = UK_SOCKET_ERR;
    } else if (events & AFD_ABORT) {
        mask |= UK_SOCKET_ERR | UK_SOCKET_HUP;
    } else if (events & AFD_DISCONNECT) {
        mask |= UK_SOCKET_IN | UK_SOCKET_RDHUP;
    }
    socket_ready(ctx, s, mask);
}

static void cancel(struct host_context *ctx, struct afd_slot *slot)
{
    struct afd_monitor *m = ctx->monitor;
    IO_STATUS_BLOCK result;
    /* Only this thread dequeues packets. The slot cannot be reused until
     * we return, so a slow cancellation never holds up a vCPU. */
    slot->cancelling = true;
    host_unlock(&ctx->socket_lock);
    NTSTATUS status = m->cancel(m->device, &slot->req.iosb, &result);
    if (!NT_SUCCESS(status) && status != STATUS_NOT_FOUND) {
        /* Fail this monitor and cancel all polls on its private device.
         * Still wait for each original packet before releasing sockets. */
        InterlockedExchange(&ctx->iocp->failure, status);
        CancelIoEx(m->device, NULL);
    }
    host_lock(&ctx->socket_lock);
}

unsigned uk_afd_batch(struct host_context *ctx, OVERLAPPED_ENTRY *packets, ULONG n,
                      bool stopping, DWORD failure)
{
    host_lock(&ctx->socket_lock);
    struct afd_monitor *m = ctx->monitor;
    if (!m) {
        host_unlock(&ctx->socket_lock);
        return 0;
    }
    stopping = stopping || host_stopping(ctx);
    for (ULONG i = 0; i < n; i++)
        complete(ctx, &packets[i], stopping || failure);
    /* A monitor-wide failure or stop affects every subscription once. */
    if ((stopping && !m->stopping) || (failure && !m->failed)) {
        m->stopping |= stopping;
        m->failed |= failure != 0;
        for (struct host_node *p = ctx->sockets.first; p; p = p->next) {
            struct host_socket *s = (struct host_socket *)p;
            if (s->afd && s->afd->req.token)
                schedule_slot(m, s->afd);
        }
    }
    while (m->changed) {
        struct afd_slot *slot = m->changed;
        unlink_slot(slot);
        struct host_socket *s = socket_lookup(ctx, slot->req.token);
        if (!s || s->close_done)
            continue;
        if (failure && !slot->failed && !s->closing && !stopping) {
            ctx->monitor_error = failure;
            slot->failed = true;
            socket_fault(ctx, s, -5);
        }
        if (slot->pending) {
            if (!slot->cancelling && (stopping || s->closing || slot->failed ||
                                      slot->req.version != slot->version))
                cancel(ctx, slot);
        } else if (!stopping && !host_stopping(ctx)) {
            if (s->closing)
                socket_closed(ctx, s);
            else if (!slot->failed && !s->fault && submit(ctx, slot)) {
                slot->failed = true;
                socket_fault(ctx, s, -5);
            }
        }
    }
    unsigned pending = m->pending;
    if (stopping && !pending)
        WakeAllConditionVariable(&ctx->changed);
    host_unlock(&ctx->socket_lock);
    return pending;
}

bool uk_afd_pending(struct host_context *ctx)
{
    struct afd_monitor *m = ctx->monitor;
    return m && m->pending;
}

void monitor_stop(struct host_context *ctx)
{
    uk_iocp_stop(ctx);
}

void monitor_destroy(struct host_context *ctx)
{
    struct afd_monitor *m = ctx->monitor;
    if (m) {
        /* Only the network initializer waits for original AFD packets.
         * The shared consumer may outlive this monitor and the VM. */
        if (!ctx->files)
            uk_iocp_join(ctx);
        host_lock(&ctx->socket_lock);
        while (m->pending)
            SleepConditionVariableSRW(&ctx->changed, &ctx->socket_lock, INFINITE, 0);
        ctx->monitor = NULL;
        host_unlock(&ctx->socket_lock);
        CloseHandle(m->device);
        free(m);
    }
}
