/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Windows backend test. Inject at API boundaries in this executable only. */
#define WIN32_NO_STATUS
#include "../socket/internal.h"
#include "../file/internal.h"
#include "../iocp.h"
#include <mswsock.h>
#include <iphlpapi.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "afd:%d: %s (error %lu)\n", __LINE__, #expr, GetLastError()); \
    exit(1); \
} } while (0)

enum injection { NONE, MISSING, OPEN_FAILED, LOOP, LAYER, NO_WAKE, BAD_TARGET,
                 NO_RESET_SWITCH, NO_EXCLUSIVE, NO_DUAL_STACK };
static enum injection inject;
static HANDLE gate;
static HANDLE mock_port;
static SOCKET owner, borrowed;
static LONG received, mixed, accepted, immediate, async_count, controls;
static HANDLE cancelling, proceed;
static LONG consumer_id;
static LONG ea_error;
static LONG combined, combined_irqs, cancel_calls;
static bool file_test;
enum batch_case { REGULAR, FILE_FIRST, AFD_FIRST, NT_MISSING, AFD_FAILED, BAD_PROVIDER };
enum { DELAYED_FILES = 8, RELEASE_FILES = 101, RELEASE_AFD };
static struct {
    bool active;
    LONG files, polls, irqs, cancelled;
    OVERLAPPED_ENTRY records[DELAYED_FILES], poll;
} delayed;

/* Retain the original kernel packets in this test executable, while
 * continuing to process control wakes and cancellation on the port. */
static void defer_packets(OVERLAPPED_ENTRY *entries, ULONG max, ULONG *n)
{
    OVERLAPPED_ENTRY input[32];
    ULONG count = *n;
    CHECK(count <= ARRAYSIZE(input));
    memcpy(input, entries, sizeof(*entries) * count);
    *n = 0;
    for (ULONG i = 0; i < count; ++i) {
        OVERLAPPED_ENTRY e = input[i];
        switch (e.lpCompletionKey) {
        case UK_IOCP_FILE:
            CHECK(delayed.files < DELAYED_FILES && !e.Internal && e.dwNumberOfBytesTransferred == 1);
            delayed.records[delayed.files] = e;
            InterlockedIncrement(&delayed.files);
            break;
        case UK_IOCP_AFD:
            CHECK(!delayed.polls);
            delayed.poll = e;
            InterlockedIncrement(&delayed.polls);
            break;
        case RELEASE_FILES:
            CHECK(delayed.files == DELAYED_FILES && max - *n >= DELAYED_FILES);
            memcpy(entries + *n, delayed.records, sizeof(delayed.records));
            *n += DELAYED_FILES;
            break;
        case RELEASE_AFD:
            CHECK(delayed.polls == 1 && *n < max);
            entries[(*n)++] = delayed.poll;
            break;
        default:
            CHECK(e.lpCompletionKey == UK_IOCP_CONTROL && *n < max);
            entries[(*n)++] = e;
            break;
        }
    }
}

static NTSTATUS NTAPI no_device(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES attrs,
                                PIO_STATUS_BLOCK iosb, PLARGE_INTEGER size, ULONG flags,
                                ULONG share, ULONG mode, ULONG opts, PVOID ea, ULONG len)
{
    (void)h; (void)access; (void)attrs; (void)iosb; (void)size; (void)flags;
    (void)share; (void)mode; (void)opts; (void)ea; (void)len;
    return (NTSTATUS)0xc0000022;
}

static NTSTATUS NTAPI reject_ea(HANDLE fd, PIO_STATUS_BLOCK io, PVOID data, ULONG size)
{
    CHECK(fd != INVALID_HANDLE_VALUE && io && data && size == 20);
    return (NTSTATUS)InterlockedCompareExchange(&ea_error, 0, 0);
}

static FARPROC get_entry(HMODULE lib, const char *name)
{
    if (!strcmp(name, "NtSetEaFile") && InterlockedCompareExchange(&ea_error, 0, 0)) {
        union { FARPROC proc; NTSTATUS (NTAPI *fn)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG); }
            cast = { .fn = reject_ea };
        return cast.proc;
    }
    if (proceed && !strcmp(name, "NtCreateFile"))
        CHECK(WaitForSingleObject(proceed, 5000) == WAIT_OBJECT_0);
    if (inject == MISSING && !strcmp(name, "NtCancelIoFileEx"))
        return NULL;
    FARPROC proc = GetProcAddress(lib, name);
    if (inject == OPEN_FAILED && !strcmp(name, "NtCreateFile")) {
        union { FARPROC proc; NTSTATUS (NTAPI *fn)(PHANDLE, ACCESS_MASK,
            POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG,
            ULONG, ULONG, PVOID, ULONG); } cast = { .fn = no_device };
        proc = cast.proc;
    }
    return proc;
}

static int provider(SOCKET fd, DWORD op, void *in, DWORD ilen, void *out, DWORD olen,
                    DWORD *bytes, WSAOVERLAPPED *ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb)
{
    if (inject == NO_RESET_SWITCH && op == SIO_UDP_CONNRESET) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    if (inject == LOOP || (inject == LAYER && fd == owner)) {
        if (op == SIO_BASE_HANDLE) {
            WSASetLastError(WSAEOPNOTSUPP);
            return SOCKET_ERROR;
        }
        CHECK(op == SIO_BSP_HANDLE_POLL);
        *(SOCKET *)out = inject == LOOP ? fd : borrowed;
        *bytes = sizeof(SOCKET);
        return 0;
    }
    return WSAIoctl(fd, op, in, ilen, out, olen, bytes, ov, cb);
}

static BOOL post(HANDLE port, DWORD bytes, ULONG_PTR key, OVERLAPPED *ov)
{
    if (inject == NO_WAKE) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return PostQueuedCompletionStatus(port, bytes, key, ov);
}

static BOOL dequeue(HANDLE port, OVERLAPPED_ENTRY *batch, ULONG max, ULONG *n,
                    DWORD timeout, BOOL alertable)
{
    if (proceed) {
        LONG id = (LONG)GetCurrentThreadId();
        LONG first = InterlockedCompareExchange(&consumer_id, id, 0);
        CHECK(!first || first == id);
    }
    CHECK(WaitForSingleObject(gate, 5000) == WAIT_OBJECT_0);
    if (!GetQueuedCompletionStatusEx(port, batch, max, n, timeout, alertable))
        return FALSE;
    if (delayed.active)
        defer_packets(batch, max, n);
    ULONG n_control = 0, n_afd = 0, n_file = 0;
    for (ULONG i = 0; i < *n; i++) {
        if (batch[i].lpCompletionKey == UK_IOCP_AFD)
            n_afd++;
        if (batch[i].lpCompletionKey == UK_IOCP_CONTROL)
            n_control++;
        if (batch[i].lpCompletionKey == UK_IOCP_FILE) {
            OVERLAPPED *ov = batch[i].lpOverlapped;
            CHECK(file_test && ov && !ov->hEvent && !ov->OffsetHigh);
            ++n_file;
            if (ov->Offset == 2)
                batch[i].Internal = (ULONG_PTR)STATUS_ACCESS_DENIED;
            if (ov->Offset == 3)
                batch[i].Internal = (ULONG_PTR)STATUS_END_OF_FILE;
            if (ov->Offset == 4)
                batch[i].Internal = (ULONG_PTR)STATUS_CANCELLED;
        }
    }
    if (n_file == 6 && n_control && n_afd)
        InterlockedIncrement(&combined);
    InterlockedExchangeAdd(&received, (LONG)n_afd);
    InterlockedExchangeAdd(&controls, (LONG)n_control);
    if (n_control >= 2 && n_afd)
        InterlockedIncrement(&mixed);
    return TRUE;
}

/* Raw backend tests observe hints before resampling. Attached VMs always
 * use the production callbacks, including the lazy ARM startup path. */
static void observe_ready(struct host_context *ctx, struct host_socket *s, uint32_t mask);
static void observe_closed(struct host_context *ctx, struct host_socket *s);
static void observe_notify(struct host_context *ctx);
#define socket_ready observe_ready
#define socket_closed observe_closed
#define socket_notify observe_notify
#define GetProcAddress get_entry
#define WSAIoctl provider
#define PostQueuedCompletionStatus post
#define GetQueuedCompletionStatusEx dequeue
#include "../socket/afd.c"
#include "../iocp.c"
#undef socket_ready
#undef socket_closed
#undef socket_notify
#undef GetProcAddress
#undef PostQueuedCompletionStatus
#undef GetQueuedCompletionStatusEx

static bool reject_child;
static int set_option(SOCKET fd, int level, int option, const char *data, int len)
{
    if ((inject == NO_EXCLUSIVE && level == SOL_SOCKET && option == SO_EXCLUSIVEADDRUSE) ||
        (inject == NO_DUAL_STACK && level == IPPROTO_IPV6 && option == IPV6_V6ONLY)) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return setsockopt(fd, level, option, data, len);
}

static BOOL set_flags(HANDLE handle, DWORD mask, DWORD flags)
{
    if (reject_child) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return SetHandleInformation(handle, mask, flags);
}

#define SetHandleInformation set_flags
#define setsockopt set_option
#include "../socket/win32.c"
#undef setsockopt
#undef SetHandleInformation
#undef WSAIoctl

/* Submit real disk reads while the port is gated. Exercise both accepted
 * return conventions even on machines where the cache favors one. The
 * request at offset four is deliberately held until cancellation. */
static BOOL read_packet(HANDLE fd, void *buffer, DWORD length, DWORD *n, OVERLAPPED *ov)
{
    CHECK(file_test && !ov->Internal && !ov->InternalHigh && !ov->hEvent && !ov->OffsetHigh);
    if (ov->Offset >= 16)
        return ReadFile(fd, buffer, length, n, ov);
    if (ov->Offset == 6) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (ov->Offset != 4) {
        BOOL ok = ReadFile(fd, buffer, length, n, ov);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING);
        if (!ov->Offset)
            return TRUE;
    }
    SetLastError(ERROR_IO_PENDING);
    return FALSE;
}

static BOOL cancel_packet(HANDLE fd, OVERLAPPED *ov)
{
    if (delayed.active) {
        CHECK(!CancelIoEx(fd, ov) && GetLastError() == ERROR_NOT_FOUND);
        InterlockedIncrement(&delayed.cancelled);
        SetLastError(ERROR_NOT_FOUND);
        return FALSE;
    }
    CHECK(file_test && (ov->Offset == 4 || ov->Offset == 5));
    InterlockedIncrement(&cancel_calls);
    if (ov->Offset == 4)
        return PostQueuedCompletionStatus(mock_port, 0, UK_IOCP_FILE, ov);
    CHECK(!CancelIoEx(fd, ov) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(ERROR_NOT_FOUND);
    return FALSE;
}

static BOOL write_packet(HANDLE fd, const void *buffer, DWORD length, DWORD *n, OVERLAPPED *ov)
{
    CHECK(file_test && !ov->Internal && !ov->InternalHigh && !ov->hEvent);
    if (!n && ov->Offset >= 16)
        return WriteFile(fd, buffer, length, n, ov);
    if (n) {
        CHECK(ov->Offset == MAXDWORD && ov->OffsetHigh == MAXDWORD && length == 3);
        return WriteFile(fd, buffer, 2, n, ov); /* A short synchronous append. */
    }
    CHECK(!ov->OffsetHigh);
    if (ov->Offset == 6) {
        SetLastError(ERROR_DISK_FULL);
        return FALSE;
    }
    if (ov->Offset != 4) {
        BOOL ok = WriteFile(fd, buffer, 1, NULL, ov);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING);
        if (!ov->Offset)
            return TRUE;
    }
    SetLastError(ERROR_IO_PENDING);
    return FALSE;
}

static BOOL fail_position(HANDLE fd, LARGE_INTEGER delta, LARGE_INTEGER *end, DWORD method)
{
    CHECK(file_test && fd != INVALID_HANDLE_VALUE && !delta.QuadPart && end && method == FILE_CURRENT);
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
}

#define ReadFile read_packet
#define WriteFile write_packet
#define SetFilePointerEx fail_position
#define CancelIoEx cancel_packet
#define GetProcAddress get_entry
#include "../file/win32.c"
#undef GetProcAddress
#undef ReadFile
#undef WriteFile
#undef SetFilePointerEx
#undef CancelIoEx

static struct afd_monitor original;

static NTSTATUS NTAPI track_submit(HANDLE dev, HANDLE ev, PIO_APC_ROUTINE fn, PVOID id,
                                   PIO_STATUS_BLOCK iosb, ULONG op, PVOID in, ULONG ilen,
                                   PVOID out, ULONG olen)
{
    struct afd_request *r = id;
    CHECK(id != iosb && &r->iosb == iosb);
    NTSTATUS rc;
    if (inject == BAD_TARGET) {
        /* Force an immediate success and mixed batch even on providers
         * returning STATUS_PENDING for an already writable socket. */
        r->poll.status = (NTSTATUS)0xc0000008;
        iosb->Status = 0;
        CHECK(PostQueuedCompletionStatus(mock_port, 0, UK_IOCP_AFD, id));
        rc = 0;
    } else {
        rc = original.poll(dev, ev, fn, id, iosb, op, in, ilen, out, olen);
    }
    if (NT_SUCCESS(rc)) {
        InterlockedIncrement(&accepted);
        InterlockedIncrement(rc == STATUS_PENDING ? &async_count : &immediate);
    }
    return rc;
}

static void start(struct host_context *ctx)
{
    CHECK(!monitor_start(ctx));
    struct afd_monitor *m = ctx->monitor;
    if (!original.poll)
        original.poll = m->poll;
    m->poll = track_submit;
}

static void observe_notify(struct host_context *ctx)
{
    if (ctx->env.groups)
        socket_notify(ctx);
    else
        WakeAllConditionVariable(&ctx->changed);
}

static void observe_ready(struct host_context *ctx, struct host_socket *s, uint32_t mask)
{
    if (ctx->env.groups) {
        socket_ready(ctx, s, mask);
        return;
    }
    if (s->stream) {
        /* Exercise the actual AFD hints, independently of the common
         * layer's synchronous recheck during a mask change. */
        if (!mask)
            return;
        s->edges |= mask;
        CHECK(!tcp_poll(s, mask, &s->mask));
        if (s->state == TCP_CONNECTING) {
            s->state = s->mask & UK_SOCKET_ERR ? TCP_FAILED : TCP_CONNECTED;
            s->want = s->state == TCP_FAILED ? 0 : UK_SOCKET_IN | UK_SOCKET_RDHUP;
        } else {
            s->reset = (s->mask & UK_SOCKET_ERR) != 0;
            s->want &= ~mask;
        }
        CHECK(!monitor_update(ctx, s, s->want));
        s->seq++;
        return;
    }
    CHECK(!s->closing && !(mask & (UK_SOCKET_ERR | UK_SOCKET_HUP)));
    CHECK(!udp_poll(s, mask, &s->mask));
    s->mask &= UK_SOCKET_IN;
    if (s->pending_error)
        s->mask |= UK_SOCKET_ERR;
    CHECK(!monitor_update(ctx, s, s->mask ? 0 : UK_SOCKET_IN));
    s->seq++;
}

static void observe_closed(struct host_context *ctx, struct host_socket *s)
{
    struct afd_monitor *m = ctx->monitor;
    CHECK(!m->pending && s->closing && !s->close_done);
    if (ctx->env.groups) {
        socket_closed(ctx, s);
        return;
    }
    CHECK(!closesocket(s->fd));
    s->close_done = true;
}

static SOCKET loopback(struct sockaddr_in *addr)
{
    SOCKET fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    u_long nonblocking = 1;
    CHECK(fd != INVALID_SOCKET && !ioctlsocket(fd, FIONBIO, &nonblocking));
    *addr = (struct sockaddr_in){ .sin_family = AF_INET };
    addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(fd, (struct sockaddr *)addr, sizeof(*addr)));
    int len = sizeof(*addr);
    CHECK(!getsockname(fd, (struct sockaddr *)addr, &len));
    return fd;
}

#define wait_batch(ctx) \
    CHECK(SleepConditionVariableSRW(&(ctx)->changed, &(ctx)->socket_lock, 5000, 0))

/* These low-level tests supply sockets without going through CREATE. */
static void register_test_socket(struct host_context *ctx, struct host_socket *s)
{
    host_insert(&ctx->sockets, &s->node, s->token);
}

static void unregister_test_socket(struct host_context *ctx, struct host_socket *s)
{
    host_remove(&ctx->sockets, &s->node);
    free(s->afd);
    s->afd = NULL;
}

static void failures(void)
{
    struct host_context c = {0};
    inject = MISSING;
    CHECK(monitor_start(&c) < 0 && !c.iocp && !c.monitor && c.monitor_error == ERROR_PROC_NOT_FOUND);
    inject = OPEN_FAILED;
    CHECK(monitor_start(&c) < 0 && !c.iocp && !c.monitor && c.monitor_error == 0xc0000022);
    inject = LOOP;
    start(&c);
    struct host_socket storage = {0}, *s = &storage;
    struct sockaddr_in addr;
    s->fd = loopback(&addr);
    s->token = 256;
    register_test_socket(&c, s);
    host_lock(&c.socket_lock);
    CHECK(monitor_update(&c, s, UK_SOCKET_IN) < 0 && c.monitor_error == WSAEOPNOTSUPP);
    inject = NONE;
    struct afd_monitor *m = c.monitor;
    HANDLE device = m->device;
    m->device = INVALID_HANDLE_VALUE;
    CHECK(monitor_update(&c, s, UK_SOCKET_IN) == -5 && !m->pending);
    m->device = device;
    unregister_test_socket(&c, s);
    s->token += 256;
    register_test_socket(&c, s);
    CHECK(!monitor_update(&c, s, UK_SOCKET_IN));
    inject = NO_WAKE;
    CHECK(monitor_update(&c, s, UK_SOCKET_OUT) == -5);
    while (!s->fault)
        wait_batch(&c);
    CHECK(s->fault == -5 && c.monitor_error == ERROR_NOT_ENOUGH_MEMORY);
    host_unlock(&c.socket_lock);
    monitor_stop(&c);
    monitor_destroy(&c);
    unregister_test_socket(&c, s);
    CHECK(!closesocket(s->fd));
    inject = NONE;
}

static void layered_provider(void)
{
    struct host_context c = {0};
    struct sockaddr_in addr;
    struct host_socket storage = {0}, *s = &storage;
    s->fd = owner = loopback(&addr);
    borrowed = loopback(&addr);
    s->token = 256;
    register_test_socket(&c, s);
    inject = LAYER;
    start(&c);
    host_lock(&c.socket_lock);
    CHECK(!monitor_update(&c, s, UK_SOCKET_IN));
    CHECK(s->afd->base == borrowed);
    s->closing = true;
    CHECK(monitor_remove(&c, s) == UK_SOCKET_CLOSE_PENDING);
    while (!s->close_done)
        wait_batch(&c);
    host_unlock(&c.socket_lock);
    monitor_stop(&c);
    monitor_destroy(&c);
    unregister_test_socket(&c, s);
    CHECK(!closesocket(borrowed));
    inject = NONE;
}

static void error_batch(void)
{
    struct host_context c = {0};
    struct sockaddr_in addr;
    struct host_socket storage = {0}, *s = &storage;
    s->fd = loopback(&addr);
    s->token = 256;
    register_test_socket(&c, s);
    inject = BAD_TARGET;
    CHECK(ResetEvent(gate));
    start(&c);
    mock_port = c.iocp->port;
    host_lock(&c.socket_lock);
    CHECK(!monitor_update(&c, s, UK_SOCKET_OUT));
    CHECK(!uk_iocp_wake(&c));
    CHECK(SetEvent(gate));
    while (!s->fault)
        wait_batch(&c);
    CHECK(s->seq == 1 && s->fault == -5 && c.monitor_error == 0xc0000008);
    CHECK(!monitor_remove(&c, s));
    host_unlock(&c.socket_lock);
    monitor_stop(&c);
    monitor_destroy(&c);
    unregister_test_socket(&c, s);
    CHECK(!closesocket(s->fd));
    inject = NONE;
}

static void exercise(unsigned rounds)
{
    struct host_context c = {0};
    struct host_socket storage = {0}, *s = &storage;
    struct sockaddr_in addr;
    SOCKET peer = loopback(&addr);
    CHECK(ResetEvent(gate));
    start(&c);
    struct afd_monitor *m = c.monitor;
    host_lock(&c.socket_lock);
    for (unsigned i = 0; i < rounds; i++) {
        *s = (struct host_socket){ .token = (uint64_t)(i + 1) << 8, .fd = loopback(&addr) };
        register_test_socket(&c, s);
        CHECK(!monitor_update(&c, s, i == 0 ? UK_SOCKET_OUT : UK_SOCKET_IN));
        struct afd_request *r = &s->afd->req;
        CHECK((void *)r != &r->iosb && m->pending == 1);
        if (!i) {
            CHECK(PostQueuedCompletionStatus(c.iocp->port, 0, UK_IOCP_CONTROL, NULL));
            CHECK(PostQueuedCompletionStatus(c.iocp->port, 0, UK_IOCP_CONTROL, NULL));
            CHECK(SetEvent(gate));
            while (!s->seq)
                wait_batch(&c);
            CHECK(mixed && !s->mask);
        }
        for (int n = 0; n < 16; n++)
            CHECK(!monitor_update(&c, s, n % 2 ? UK_SOCKET_IN : UK_SOCKET_OUT));
        if (i % 2)
            CHECK(sendto(peer, "a", 1, 0, (struct sockaddr *)&addr, sizeof(addr)) == 1);
        if (i % 4 == 1) {
            while (!s->mask)
                wait_batch(&c);
            char b;
            CHECK(recv(s->fd, &b, 1, 0) == 1 && b == 'a');
            CHECK(!monitor_update(&c, s, UK_SOCKET_IN));
        }
        s->closing = true;
        CHECK(monitor_remove(&c, s) == UK_SOCKET_CLOSE_PENDING);
        while (!s->close_done)
            wait_batch(&c);
        CHECK(!s->fault && !m->pending);
        unregister_test_socket(&c, s);
    }
    host_unlock(&c.socket_lock);
    monitor_stop(&c);
    monitor_destroy(&c);
    CHECK(!closesocket(peer));
}

static uk_syscall_req_t request(uint32_t op, uint64_t token)
{
    return (uk_syscall_req_t){
        .size = sizeof(uk_syscall_req_t), .group = UK_SYSCALL_SOCKET, .op = op, .token = token };
}

static void irq(void *cookie, uint32_t mask)
{
    CHECK(mask == (1U << UK_IRQ_SOCK) && SetEvent(cookie));
}

static void register_events(struct host_context *ctx, struct uk_socket_ring *ring)
{
    uk_syscall_req_t req = request(UK_HOST_SOCKET_OP_RING, 0);
    ring->state.armed = 1;
    req.output = ring;
    req.len = sizeof(*ring);
    CHECK(!uk_host_socket_ring(ctx, &req));
}

/* These gated batches have at most six results. None may need a space
 * notification, and no more records can arrive until the next submission. */
static void advance(struct uk_ring_state *state, uint32_t head)
{
    CHECK(host_ring_exchange(&state->head, head + 1) == head);
    CHECK(!host_ring_load(&state->waiting));
    if (host_ring_load(&state->tail) == head + 1) {
        host_ring_exchange(&state->armed, 1);
        CHECK(host_ring_load(&state->tail) == head + 1);
    }
}

static uint64_t take(struct host_context *ctx, uint32_t kind, uint64_t token)
{
    CHECK(WaitForSingleObject(ctx->env.cookie, 5000) == WAIT_OBJECT_0);
    struct uk_socket_ring *ring = ctx->socket_ring;
    uint32_t head = host_ring_load(&ring->state.head);
    CHECK(host_ring_load(&ring->state.tail) == head + 1);
    struct uk_host_socket_event e = ring->entries[head % UK_RING_CAPACITY];
    advance(&ring->state, head);
    CHECK(e.kind == kind && e.token == token && !e.reserved);
    if (kind == UK_HOST_SOCKET_EVENT_READY)
        CHECK(e.edges == UK_SOCKET_IN && e.mask == (UK_SOCKET_IN | UK_SOCKET_OUT));
    else
        CHECK(!e.edges && !e.mask && !e.seq);
    return e.seq;
}

struct caller {
    struct host_context *ctx;
    HANDLE launch;
    uk_syscall_req_t req;
    int64_t rc;
};

static DWORD WINAPI call_socket(void *arg)
{
    struct caller *c = arg;
    CHECK(WaitForSingleObject(c->launch, 5000) == WAIT_OBJECT_0);
    c->rc = c->req.op == UK_HOST_SOCKET_OP_ARM ? uk_host_socket_arm(c->ctx, &c->req) :
                                                 uk_host_socket_close(c->ctx, &c->req);
    return 0;
}

enum phase { STARTING, ARMING, CHANGING, CLOSING };

static void compete(struct host_context *ctx, enum phase phase, uint64_t token, uint64_t stale)
{
    struct caller calls[4];
    HANDLE threads[ARRAYSIZE(calls)];
    HANDLE launch = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(launch);
    for (unsigned i = 0; i < ARRAYSIZE(calls); i++) {
        bool close = !i && (phase == CLOSING || (phase == ARMING && stale));
        uint32_t op = close ? UK_HOST_SOCKET_OP_CLOSE : UK_HOST_SOCKET_OP_ARM;
        uint64_t target = close && phase == ARMING ? stale : token;
        calls[i] = (struct caller){ ctx, launch, request(op, target), 0 };
        if (!close && (phase != CHANGING || (i & 1)))
            calls[i].req.args.socket.flags = UK_SOCKET_IN;
        threads[i] = CreateThread(NULL, 0, call_socket, &calls[i], 0, NULL);
        CHECK(threads[i]);
    }
    CHECK(SetEvent(launch));
    CHECK(WaitForMultipleObjects(ARRAYSIZE(threads), threads, TRUE, 5000) == WAIT_OBJECT_0);
    for (unsigned i = 0; i < ARRAYSIZE(calls); i++) {
        struct caller *c = &calls[i];
        CHECK(CloseHandle(threads[i]));
        if (phase == STARTING)
            CHECK(c->rc == -115);
        else if (c->req.op == UK_HOST_SOCKET_OP_CLOSE)
            CHECK(c->rc == (phase == CLOSING ? UK_SOCKET_CLOSE_PENDING : -9));
        else if (phase != CLOSING || c->rc != -9) {
            CHECK(!c->rc && c->req.result.socket.mask == UK_SOCKET_OUT);
            uint64_t seq = c->req.result.socket.seq;
            CHECK(seq);
            for (unsigned j = 0; j < i; j++)
                CHECK(calls[j].req.result.socket.seq != seq);
        }
    }
    CHECK(CloseHandle(launch));
}

static NTSTATUS NTAPI pause_cancel(HANDLE dev, PIO_STATUS_BLOCK iosb, PIO_STATUS_BLOCK out)
{
    CHECK(SetEvent(cancelling));
    CHECK(WaitForSingleObject(proceed, 5000) == WAIT_OBJECT_0);
    return original.cancel(dev, iosb, out);
}

static void concurrent_arm(void)
{
    enum { ROUNDS = 32 };
    uk_syscall_table_t table;
    CHECK(!uk_host_syscalls_init(&table, sizeof(table)));
    uk_syscall_env_t env = {
        .struct_size = sizeof(env), .groups = UK_SYSCALL_SOCKET,
        .raise_irq = irq, .cookie = CreateEventW(NULL, FALSE, FALSE, NULL) };
    consumer_id = 0;
    cancelling = CreateEventW(NULL, FALSE, FALSE, NULL);
    proceed = CreateEventW(NULL, FALSE, FALSE, NULL);
    void *opaque;
    CHECK(cancelling && proceed && env.cookie && !table.attach(&env, &opaque));
    struct host_context *ctx = opaque;
    struct uk_socket_ring events = {0};
    register_events(ctx, &events);
    struct sockaddr_in addr;
    SOCKET peer = loopback(&addr);
    SOCKET handles[ROUNDS];
    uint64_t tokens[ROUNDS];
    unsigned reused = 0;
    LONG before = received;
    for (unsigned i = 0; i < ROUNDS; i++) {
        uk_syscall_req_t req = request(UK_HOST_SOCKET_OP_CREATE, 0);
        req.args.socket.type = 2;
        req.args.socket.addr.family = 2;
        if (!i) {
            CHECK(uk_host_socket_create(ctx, &req) == -115 && !req.result.socket.token);
            take(ctx, UK_HOST_SOCKET_EVENT_INIT, 0);
        }
        CHECK(!uk_host_socket_create(ctx, &req));
        uint64_t token = req.result.socket.token;
        CHECK(token && (!i || token > tokens[i - 1]));
        req = request(UK_HOST_SOCKET_OP_BIND, token);
        req.args.socket.addr = (struct uk_socket_address){ .family = 2, .address = {127, 0, 0, 1} };
        CHECK(!uk_host_socket_bind(ctx, &req));
        struct host_socket *active = socket_lookup(ctx, token);
        CHECK(active);
        SOCKET fd = active->fd;
        int len = sizeof(addr);
        CHECK(!getsockname(fd, (struct sockaddr *)&addr, &len));
        if (!i) {
            CHECK(!ctx->iocp && !ctx->monitor);
            CHECK(!uk_host_socket_starts(ctx, UK_HOST_SOCKET_OP_ARM));
            compete(ctx, STARTING, token, 0);
            CHECK(!uk_host_socket_monitor(ctx) && SetEvent(proceed));
            take(ctx, UK_HOST_SOCKET_EVENT_INIT, 0);
            CHECK(uk_host_socket_monitor(ctx) == 1);
            host_lock(&ctx->socket_lock);
            struct afd_monitor *m = ctx->monitor;
            original.poll = m->poll;
            original.cancel = m->cancel;
            m->cancel = pause_cancel;
            m->poll = track_submit;
            host_unlock(&ctx->socket_lock);
        }
        /* The slot always recycles. If Windows also recycled a numeric
         * handle, race CLOSE with the token that owned that handle. */
        uint64_t stale = i ? tokens[i - 1] : 0;
        for (unsigned j = i; j; j--) {
            if (handles[j - 1] == fd) {
                stale = tokens[j - 1];
                reused++;
                break;
            }
        }
        handles[i] = fd;
        tokens[i] = token;
        compete(ctx, ARMING, token, stale);
        /* The consumer drops socket_lock while cancelling version one.
         * Change interests again and let a real packet beat cancellation. */
        req = request(UK_HOST_SOCKET_OP_ARM, token);
        CHECK(!uk_host_socket_arm(ctx, &req));
        CHECK(WaitForSingleObject(cancelling, 5000) == WAIT_OBJECT_0);
        compete(ctx, CHANGING, token, 0);
        req.args.socket.flags = UK_SOCKET_IN;
        CHECK(!uk_host_socket_arm(ctx, &req));
        struct afd_monitor *m = ctx->monitor;
        struct afd_slot *slot = active->afd;
        CHECK(m->pending == 1 && slot->cancelling && slot->req.token == token);
        CHECK(slot->req.version == 1 && slot->version > 1 && accepted == received + 1);
        char tag = (char)i;
        CHECK(sendto(peer, &tag, 1, 0, (struct sockaddr *)&addr, len) == 1);
        WSAPOLLFD p = { fd, POLLRDNORM, 0 };
        CHECK(WSAPoll(&p, 1, 5000) == 1 && SetEvent(proceed));
        uint64_t seq = take(ctx, UK_HOST_SOCKET_EVENT_READY, token);
        CHECK(seq > req.result.socket.seq);

        /* Reading rearms IN. Close during the second cancellation. No
         * completion from either request may target the next generation. */
        char byte;
        req = request(UK_HOST_SOCKET_OP_RECV, token);
        req.output = &byte;
        req.len = 1;
        CHECK(uk_host_socket_recv(ctx, &req) == 1 && byte == tag);
        CHECK(req.result.socket.seq > seq && req.result.socket.mask == UK_SOCKET_OUT);
        CHECK(WaitForSingleObject(cancelling, 5000) == WAIT_OBJECT_0);
        compete(ctx, CLOSING, token, 0);
        CHECK(slot->pending && slot->cancelling && slot->req.token == token);
        CHECK(active->closing && !active->close_done);
        CHECK(SetEvent(proceed));
        take(ctx, UK_HOST_SOCKET_EVENT_CLOSE_DONE, token);
        CHECK(!m->pending && !socket_lookup(ctx, token));
        CHECK(accepted == received && received - before == (LONG)(i + 1) * 2);
    }
    CHECK(uk_host_socket_starts(ctx, UK_HOST_SOCKET_OP_CREATE) == 1);
    CHECK(uk_host_socket_starts(ctx, UK_HOST_SOCKET_OP_ARM) == 1);
    CHECK((DWORD)consumer_id == GetThreadId(ctx->iocp->thread));
    table.detach(ctx);
    CHECK(!uk_host_socket_contexts() && !closesocket(peer));
    CHECK(CloseHandle(env.cookie) && CloseHandle(cancelling) && CloseHandle(proceed));
    proceed = NULL;
    printf("AFD race: 4 callers, one IOCP consumer, %d generations, %u reused handles, %ld packets\n",
           ROUNDS, reused, received - before);
}

static void stop_pending(void)
{
    enum { SLOTS = 80 };
    struct host_context vm[4] = {0};
    struct host_socket sockets[4][SLOTS] = {0};
    LONG before = received;
    CHECK(ResetEvent(gate));
    struct sockaddr_in addr;
    SOCKET peer = loopback(&addr);
    for (unsigned i = 0; i < ARRAYSIZE(vm); i++) {
        struct host_context *c = &vm[i];
        start(c);
        host_lock(&c->socket_lock);
        for (unsigned j = 0; j < SLOTS; j++) {
            struct host_socket *s = &sockets[i][j];
            s->fd = loopback(&addr);
            s->token = 1 + i * SLOTS + j;
            register_test_socket(c, s);
            CHECK(!monitor_update(c, s, UK_SOCKET_IN));
            if (!(j % 3))
                CHECK(sendto(peer, "a", 1, 0, (struct sockaddr *)&addr, sizeof(addr)) == 1);
        }
        CHECK(uk_afd_pending(c));
        host_unlock(&c->socket_lock);
    }
    for (unsigned i = 0; i < ARRAYSIZE(vm); i++)
        monitor_stop(&vm[i]);
    CHECK(accepted - before == SLOTS * (LONG)ARRAYSIZE(vm) && received == before);
    CHECK(SetEvent(gate));
    for (unsigned i = 0; i < ARRAYSIZE(vm); i++) {
        monitor_destroy(&vm[i]);
        CHECK(!vm[i].iocp && !vm[i].monitor);
        for (unsigned j = 0; j < SLOTS; j++) {
            CHECK(!sockets[i][j].seq);
            CHECK(!closesocket(sockets[i][j].fd));
            unregister_test_socket(&vm[i], &sockets[i][j]);
        }
        free(vm[i].sockets.buckets);
    }
    CHECK(!closesocket(peer));
    CHECK(received == accepted);
    printf("AFD stop: %ld requests retired across %zu VMs\n", received - before, ARRAYSIZE(vm));
}

static void half_close(struct host_context *c, SOCKET peer)
{
    struct host_socket *s = socket_lookup(c, 256);
    struct afd_slot *slot = s->afd;
    CHECK(send(peer, "hello", 5, 0) == 5 && !shutdown(peer, SD_SEND));
    while (!(s->edges & UK_SOCKET_RDHUP) && !s->fault)
        wait_batch(c);
    CHECK(!s->fault && (s->mask & UK_SOCKET_IN) && !(s->mask & UK_SOCKET_HUP));
    char block[16384] = {0};
    CHECK(recv(s->fd, block, sizeof(block), 0) == 5 && !memcmp(block, "hello", 5));
    CHECK(recv(s->fd, block, sizeof(block), 0) == 0);
    /* Fill both queues. Allow ACKs already in flight to free space before
     * deciding that the receiver really has closed its window. */
    int total = 0;
    for (;;) {
        int n = send(s->fd, block, sizeof(block), 0);
        if (n > 0) {
            total += n;
            CHECK(total < 16 * 1024 * 1024);
            continue;
        }
        CHECK(n == SOCKET_ERROR && socket_last_error() == -11);
        Sleep(50);
        CHECK(!tcp_poll(s, 0, &s->mask));
        if (!(s->mask & UK_SOCKET_OUT))
            break;
    }
    s->edges = 0;
    s->want = UK_SOCKET_OUT;
    CHECK(!monitor_update(c, s, s->want));
    while (!s->fault && slot->req.version != slot->version)
        wait_batch(c);
    CHECK(!s->fault && slot->pending &&
          slot->req.events == (AFD_SEND | AFD_ABORT | AFD_LOCAL_CLOSE));
    LONG before = InterlockedCompareExchange(&received, 0, 0);
    LONG wake = InterlockedCompareExchange(&controls, 0, 0);
    CHECK(!uk_iocp_wake(c));
    while (InterlockedCompareExchange(&controls, 0, 0) == wake)
        wait_batch(c);
    host_unlock(&c->socket_lock);
    Sleep(50);
    host_lock(&c->socket_lock);
    CHECK(InterlockedCompareExchange(&received, 0, 0) == before && !s->edges);
    host_unlock(&c->socket_lock);
    for (int left = total; left > 0;) {
        int n = recv(peer, block, sizeof(block), 0);
        CHECK(n > 0 && n <= left);
        left -= n;
    }
    host_lock(&c->socket_lock);
    while (!(s->edges & UK_SOCKET_OUT) && !s->fault)
        wait_batch(c);
    CHECK(!s->fault && s->edges == UK_SOCKET_OUT && (s->mask & UK_SOCKET_OUT));
    CHECK(!(slot->want & (AFD_RECEIVE | AFD_DISCONNECT | AFD_SEND)));
    CHECK(send(s->fd, "!", 1, 0) == 1 && recv(peer, block, 1, 0) == 1 && block[0] == '!');
    printf("TCP FIN: tail=5, blocked=%d, control wake, idle packets=0, reverse write OK\n", total);
}

enum tcp_case { FIN, RESET, REFUSED };

static void tcp_events(enum tcp_case mode)
{
    struct host_context c = {0};
    struct host_socket storage = {0}, *s = &storage;
    SOCKET server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in addr = { .sin_family = AF_INET };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof(addr), buf = 16384;
    CHECK(server != INVALID_SOCKET && !bind(server, (struct sockaddr *)&addr, size));
    CHECK(!getsockname(server, (struct sockaddr *)&addr, &size));
    CHECK(!setsockopt(server, SOL_SOCKET, SO_RCVBUF, (char *)&buf, sizeof(buf)));
    if (mode != REFUSED)
        CHECK(!listen(server, 1));
    start(&c);
    s->token = 256;
    register_test_socket(&c, s);
    s->stream = true;
    CHECK(!socket_open(&c, true, false, &s->fd));
    CHECK(!socket_option(s, true, SOL_SOCKET, SO_SNDBUF, &buf));
    host_lock(&c.socket_lock);
    CHECK(!monitor_update(&c, s, 0));
    CHECK(!connect(s->fd, (struct sockaddr *)&addr, size) || socket_last_error() == -11);
    s->state = TCP_CONNECTING;
    CHECK(!monitor_update(&c, s, UK_SOCKET_OUT));
    while (s->state == TCP_CONNECTING && !s->fault)
        wait_batch(&c);
    CHECK(!s->fault);
    int code = 0, len = sizeof(code);
    CHECK(!getsockopt(s->fd, SOL_SOCKET, SO_ERROR, (char *)&code, &len));
    if (mode == REFUSED) {
        CHECK(s->state == TCP_FAILED && s->connect_error_hint == 111);
        CHECK(socket_error_code(code) == -111);
    } else {
        CHECK(!code && s->state == TCP_CONNECTED && s->mask == UK_SOCKET_OUT);
        SOCKET peer = accept(server, NULL, NULL);
        DWORD timeout = 5000;
        CHECK(peer != INVALID_SOCKET);
        CHECK(!setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout)));
        s->edges = 0;
        if (mode == RESET) {
            struct linger reset = { 1, 0 };
            CHECK(!setsockopt(peer, SOL_SOCKET, SO_LINGER, (char *)&reset, sizeof(reset)));
            CHECK(!closesocket(peer));
            while (!s->reset && !s->fault)
                wait_batch(&c);
            CHECK(!s->fault && (s->edges & UK_SOCKET_HUP) && !(s->edges & UK_SOCKET_RDHUP));
        } else {
            half_close(&c, peer);
            CHECK(!closesocket(peer));
        }
    }
    s->closing = true;
    CHECK(monitor_remove(&c, s) == UK_SOCKET_CLOSE_PENDING);
    while (!s->close_done)
        wait_batch(&c);
    host_unlock(&c.socket_lock);
    monitor_stop(&c);
    monitor_destroy(&c);
    unregister_test_socket(&c, s);
    socket_cleanup(&c);
    CHECK(!closesocket(server));
}

static void finish_connection(SOCKET fd, SOCKET peer)
{
    char byte;
    struct host_socket child = { .fd = fd, .stream = true };
    CHECK(!socket_check(&child));
    CHECK(recv(fd, &byte, 1, 0) == SOCKET_ERROR && socket_last_error() == -11);
    CHECK(!shutdown(fd, SD_SEND) && recv(peer, &byte, 1, 0) == 0);
    CHECK(!shutdown(peer, SD_SEND));
    fd_set ready;
    FD_ZERO(&ready);
    FD_SET(fd, &ready);
    struct timeval limit = {5, 0};
    CHECK(select(0, &ready, NULL, NULL, &limit) == 1 && recv(fd, &byte, 1, 0) == 0);
    CHECK(!closesocket(fd) && !closesocket(peer));
}

static int native_option(SOCKET fd, int level, int option)
{
    int value = 0, len = sizeof(value);
    CHECK(!getsockopt(fd, level, option, (char *)&value, &len));
    return value;
}

static void set_and_read(struct host_socket *s, int level, int option, int value)
{
    int actual = -1;
    CHECK(!socket_option(s, true, level, option, &value));
    CHECK(!socket_option(s, false, level, option, &actual));
    if (level == SOL_SOCKET && (option == SO_SNDBUF || option == SO_RCVBUF))
        CHECK(actual > 0 && actual == native_option(s->fd, level, option));
    else
        CHECK(actual == value);
}

static void linger_close(SOCKET fd, SOCKET peer, int abortive)
{
    struct host_socket child = { .fd = fd, .stream = true };
    set_and_read(&child, SOL_SOCKET, SO_KEEPALIVE, 1);
    set_and_read(&child, IPPROTO_TCP, TCP_NODELAY, 1);
    CHECK(native_option(fd, SOL_SOCKET, SO_KEEPALIVE));
    CHECK(native_option(fd, IPPROTO_TCP, TCP_NODELAY));
    set_and_read(&child, SOL_SOCKET, SO_KEEPALIVE, 0);
    set_and_read(&child, IPPROTO_TCP, TCP_NODELAY, 0);
    set_and_read(&child, SOL_SOCKET, SO_RCVBUF, 16384);
    set_and_read(&child, SOL_SOCKET, SO_SNDBUF, 8192);
    set_and_read(&child, SOL_SOCKET, SO_LINGER, !abortive);
    set_and_read(&child, SOL_SOCKET, SO_LINGER, abortive);
    struct linger mode;
    int len = sizeof(mode);
    CHECK(!getsockopt(fd, SOL_SOCKET, SO_LINGER, (char *)&mode, &len));
    CHECK((mode.l_onoff != 0) == abortive && !mode.l_linger);
    CHECK(!socket_close(fd));
    char byte;
    int n = recv(peer, &byte, 1, 0);
    if (abortive)
        CHECK(n == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET);
    else
        CHECK(!n);
    CHECK(!closesocket(peer));
}

static void udp_reset(int isolated)
{
    struct host_context c = {0};
    struct host_socket storage = {0}, *s = &storage;
    struct sockaddr_in local = { .sin_family = AF_INET }, addr;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    s->token = 256;
    register_test_socket(&c, s);
    CHECK(!socket_open(&c, false, false, &s->fd));
    int len = sizeof(local);
    CHECK(!bind(s->fd, (struct sockaddr *)&local, len));
    CHECK(!getsockname(s->fd, (struct sockaddr *)&local, &len));
    s->bound = true;
    SOCKET peer = loopback(&addr);
    struct uk_socket_address dest = { .family = 2, .port = addr.sin_port,
                                      .address = {127, 0, 0, 1} }, none = {0};
    inject = NO_RESET_SWITCH;
    CHECK(udp_associate(s, &dest) == -13 && !s->udp_connected);
    CHECK(getpeername(s->fd, (struct sockaddr *)&addr, &len) == SOCKET_ERROR);
    CHECK(WSAGetLastError() == WSAENOTCONN);
    inject = NONE;
    CHECK(!udp_associate(s, &dest) && s->udp_connected);
    inject = NO_RESET_SWITCH;
    CHECK(udp_associate(s, &none) == -13 && s->udp_connected);
    CHECK(!getpeername(s->fd, (struct sockaddr *)&addr, &len) && addr.sin_port == dest.port);
    inject = NONE;

    /* A short MSG_PEEK for error detection must preserve the datagram. */
    static char data[65507], packet[65507];
    memset(data, 0x5a, sizeof(data));
    CHECK(sendto(peer, data, sizeof(data), 0, (struct sockaddr *)&local, len) == sizeof(data));
    WSAPOLLFD p = { s->fd, POLLRDNORM, 0 };
    CHECK(WSAPoll(&p, 1, 3000) == 1);
    uint32_t mask;
    CHECK(!udp_poll(s, 0, &mask) && (mask & UK_SOCKET_IN) && !s->pending_error);
    CHECK(recvfrom(s->fd, packet, sizeof(packet), 0,
                   (struct sockaddr *)&addr, &len) == sizeof(data));
    CHECK(!memcmp(data, packet, sizeof(data)) && addr.sin_port == dest.port);
    CHECK(!closesocket(peer));

    start(&c);
    host_lock(&c.socket_lock);
    /* Consume the first error synchronously, before its AFD packet. */
    CHECK(!monitor_update(&c, s, UK_SOCKET_IN));
    CHECK(send(s->fd, "a", 1, 0) == 1);
    int ready = WSAPoll(&p, 1, isolated ? 500 : 3000);
    if (isolated && !ready)
        exit(75); /* udp.py retries only missing port-unreachable responses. */
    CHECK(ready == 1);
    CHECK(!udp_poll(s, 0, &mask) && !(mask & UK_SOCKET_IN) && s->pending_error == 111);
    s->pending_error = 0;
    while (!s->seq && !s->fault)
        wait_batch(&c);
    CHECK(!s->fault && !s->pending_error && !s->mask);
    /* Let IOCP process the second error. Later polls and receives must
     * never observe either error a second time. */
    CHECK(send(s->fd, "b", 1, 0) == 1);
    ULONGLONG deadline = GetTickCount64() + (isolated ? 500 : 5000);
    while (!s->pending_error && !s->fault) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline || !SleepConditionVariableSRW(&c.changed, &c.socket_lock,
                                                         (DWORD)(deadline - now), 0)) {
            CHECK(isolated && (now >= deadline || GetLastError() == ERROR_TIMEOUT));
            exit(75);
        }
    }
    CHECK(!s->fault && s->pending_error == 111 && s->mask == UK_SOCKET_ERR);
    s->pending_error = 0;
    CHECK(!udp_poll(s, UK_SOCKET_IN, &mask) && !(mask & UK_SOCKET_IN) && !s->pending_error);
    CHECK(recv(s->fd, packet, 1, 0) == SOCKET_ERROR && socket_last_error() == -11);
    CHECK(!udp_associate(s, &none) && !s->udp_connected);
    CHECK(!getsockname(s->fd, (struct sockaddr *)&addr, &len) && addr.sin_port == local.sin_port);
    addr.sin_port = dest.port;
    CHECK(sendto(s->fd, "c", 1, 0, (struct sockaddr *)&addr, len) == 1);
    CHECK(!WSAPoll(&p, 1, 100));
    s->closing = true;
    CHECK(monitor_remove(&c, s) == UK_SOCKET_CLOSE_PENDING);
    while (!s->close_done)
        wait_batch(&c);
    host_unlock(&c.socket_lock);
    monitor_stop(&c);
    monitor_destroy(&c);
    unregister_test_socket(&c, s);
    socket_cleanup(&c);
    puts("AFD UDP: reset switch rollback, 65507-byte peek, synchronous and queued errors OK");
}

static void tcp_listener(void)
{
    struct host_context c = {0};
    struct host_socket storage = {0}, *s = &storage;
    struct sockaddr_in addr = { .sin_family = AF_INET };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    start(&c);
    s->token = 256;
    register_test_socket(&c, s);
    s->stream = true;
    CHECK(!socket_open(&c, true, false, &s->fd) && !socket_check(s));
    host_lock(&c.socket_lock);
    CHECK(!monitor_update(&c, s, 0));
    struct afd_slot *slot = s->afd;
    set_and_read(s, SOL_SOCKET, SO_REUSEADDR, 1);
    CHECK(!native_option(s->fd, SOL_SOCKET, SO_REUSEADDR));
    struct uk_socket_address local = { .family = 2, .address = {127, 0, 0, 1} };
    inject = NO_EXCLUSIVE;
    CHECK(socket_bind(s, &local) == -13 && s->bind_error == WSAEACCES && !s->bound);
    inject = NONE;
    CHECK(!socket_bind(s, &local) && !s->bind_error && s->bound);
    CHECK(native_option(s->fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE));
    int len = sizeof(addr);
    CHECK(!getsockname(s->fd, (struct sockaddr *)&addr, &len) && addr.sin_port);
    local.port = addr.sin_port;
    CHECK(!listen(s->fd, 8));
    s->state = TCP_LISTENING;
    set_and_read(s, SOL_SOCKET, SO_REUSEADDR, 0);
    set_and_read(s, SOL_SOCKET, SO_REUSEADDR, 1);
    CHECK(native_option(s->fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE));
    struct host_socket other = { .stream = true };
    CHECK(!socket_open(&c, true, false, &other.fd));
    set_and_read(&other, SOL_SOCKET, SO_REUSEADDR, 1);
    int rc_bind = socket_bind(&other, &local);
    int conflict = other.bind_error;
    CHECK(conflict == WSAEADDRINUSE || conflict == WSAEACCES);
    CHECK(rc_bind == socket_error_code(conflict) && !other.bound);
    CHECK(!closesocket(other.fd));
    CHECK(!socket_open(&c, true, false, &other.fd));
    BOOL reuse = TRUE;
    CHECK(!setsockopt(other.fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse)));
    CHECK(bind(other.fd, (struct sockaddr *)&addr, len) == SOCKET_ERROR);
    int denied = WSAGetLastError();
    CHECK(denied == WSAEACCES || denied == WSAEADDRINUSE);
    CHECK(!closesocket(other.fd));
    for (int batch = 0; batch < 2; ++batch) {
        s->edges = 0;
        s->want = UK_SOCKET_IN;
        CHECK(!monitor_update(&c, s, UK_SOCKET_IN | UK_SOCKET_OUT | UK_SOCKET_RDHUP));
        CHECK(slot->want == (AFD_ACCEPT | AFD_ABORT | AFD_LOCAL_CLOSE));
        SOCKET peers[2];
        for (unsigned i = 0; i < ARRAYSIZE(peers); ++i) {
            peers[i] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            DWORD timeout = 5000;
            CHECK(peers[i] != INVALID_SOCKET);
            CHECK(!setsockopt(peers[i], SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout)));
            CHECK(!connect(peers[i], (struct sockaddr *)&addr, len));
        }
        while (!s->edges && !s->fault)
            wait_batch(&c);
        CHECK(!s->fault && s->edges == UK_SOCKET_IN && s->mask == UK_SOCKET_IN);
        CHECK(!(slot->want & AFD_ACCEPT));
        for (unsigned i = 0; i < ARRAYSIZE(peers); ++i) {
            SOCKET child = INVALID_SOCKET;
            reject_child = batch && i == 1;
            int rc = socket_accept(s->fd, &child);
            if (reject_child) {
                CHECK(rc == -13 && child == INVALID_SOCKET);
                CHECK(!closesocket(peers[i]));
                reject_child = false;
            } else {
                CHECK(!rc);
                if (!batch)
                    linger_close(child, peers[i], i == 1);
                else
                    finish_connection(child, peers[i]);
            }
            CHECK(!tcp_poll(s, UK_SOCKET_IN, &s->mask));
            CHECK(s->mask == (i ? 0 : UK_SOCKET_IN));
        }
        SOCKET empty = INVALID_SOCKET;
        CHECK(socket_accept(s->fd, &empty) == -11 && empty == INVALID_SOCKET);
    }
    s->closing = true;
    CHECK(monitor_remove(&c, s) == UK_SOCKET_CLOSE_PENDING);
    while (!s->close_done)
        wait_batch(&c);
    host_unlock(&c.socket_lock);
    for (int i = 0; i < 3; ++i) {
        other = (struct host_socket){ .stream = true };
        CHECK(!socket_open(&c, true, false, &other.fd));
        set_and_read(&other, SOL_SOCKET, SO_REUSEADDR, 1);
        CHECK(!socket_bind(&other, &local) && other.bound && !other.bind_error);
        CHECK(!listen(other.fd, 1) && !closesocket(other.fd));
    }
    monitor_stop(&c);
    monitor_destroy(&c);
    unregister_test_socket(&c, s);
    socket_cleanup(&c);
    printf("AFD ACCEPT: FIN/RST, conflict=%d, reuse=%d, exclusive rebind OK\n", conflict, denied);
}

static void ipv6_protocol(SOCKET fd, int protocol)
{
    WSAPROTOCOL_INFOW info;
    int size = sizeof(info);
    CHECK(!getsockopt(fd, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&info, &size));
    CHECK(size == sizeof(info) && info.iAddressFamily == AF_INET6 && info.iProtocol == protocol);
}

static void dual_stack(bool stream)
{
    struct host_context c = {0};
    struct host_socket storage = {0}, *s = &storage;
    *s = (struct host_socket){ .token = 256, .fd = INVALID_SOCKET, .stream = stream, .ipv6 = true };
    register_test_socket(&c, s);
    inject = NO_DUAL_STACK;
    CHECK(socket_open(&c, stream, true, &s->fd) == -13 && s->fd == INVALID_SOCKET);
    inject = NONE;
    CHECK(!socket_open(&c, stream, true, &s->fd) && !socket_check(s));
    ipv6_protocol(s->fd, stream ? IPPROTO_TCP : IPPROTO_UDP);
    struct uk_socket_address local = {0};
    CHECK(!socket_name(s, false, &local) && local.family == 10 && !local.port);
    CHECK(!native_option(s->fd, IPPROTO_IPV6, IPV6_V6ONLY));
    set_and_read(s, IPPROTO_IPV6, IPV6_V6ONLY, 1);
    set_and_read(s, IPPROTO_IPV6, IPV6_V6ONLY, 0);
    CHECK(!socket_bind(s, &local) && !socket_name(s, false, &local) && local.port);
    int enabled = 1;
    CHECK(socket_option(s, true, IPPROTO_IPV6, IPV6_V6ONLY, &enabled) == -22);
    if (stream) {
        CHECK(!listen(s->fd, 2));
        s->state = TCP_LISTENING;
    }
    start(&c);
    host_lock(&c.socket_lock);
    struct afd_monitor *m = c.monitor;
    inject = LOOP;
    CHECK(monitor_update(&c, s, UK_SOCKET_IN) == -95 && !m->pending);
    inject = NONE;
    struct afd_slot *slot = s->afd;
    for (int v4 = 0; v4 <= 1; v4++) {
        s->mask = s->edges = 0;
        s->want = UK_SOCKET_IN;
        CHECK(!monitor_update(&c, s, s->want));
        CHECK(slot->base != INVALID_SOCKET && slot->pending && slot->req.token == s->token);
        CHECK(slot->want & (stream ? AFD_ACCEPT : AFD_RECEIVE));
        SOCKET peer = socket(v4 ? AF_INET : AF_INET6, stream ? SOCK_STREAM : SOCK_DGRAM, 0);
        DWORD timeout = 5000;
        CHECK(peer != INVALID_SOCKET);
        CHECK(!setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout)));
        union host_address dest = {0};
        if (v4) {
            dest.v4.sin_family = AF_INET;
            dest.v4.sin_port = local.port;
            dest.v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        } else {
            dest.v6.sin6_family = AF_INET6;
            dest.v6.sin6_port = local.port;
            dest.v6.sin6_addr = in6addr_loopback;
        }
        int len = v4 ? sizeof(dest.v4) : sizeof(dest.v6);
        CHECK(!connect(peer, &dest.sa, len));
        if (!stream)
            CHECK(send(peer, "v", 1, 0) == 1);
        while (!s->mask && !s->fault)
            wait_batch(&c);
        CHECK(s->mask == UK_SOCKET_IN && !s->fault);
        struct uk_socket_address remote = {0};
        if (stream) {
            struct host_socket child = { .stream = true, .ipv6 = true };
            CHECK(!socket_accept(s->fd, &child.fd));
            CHECK(!socket_name(&child, true, &remote));
            finish_connection(child.fd, peer);
        } else {
            char byte;
            uk_syscall_req_t probe = request(UK_HOST_SOCKET_OP_READABLE_BYTES, s->token);
            CHECK(udp_call(&c, s, probe.op, &probe) == 1);
            char *packet = c.udp_packet;
            CHECK(packet);
            uk_syscall_req_t req = request(UK_HOST_SOCKET_OP_RECV, s->token);
            req.output = &byte;
            req.len = 1;
            CHECK(udp_call(&c, s, req.op, &req) == 1 && byte == 'v');
            CHECK(c.udp_packet == packet);
            remote = req.result.socket.addr;
            struct uk_socket_address none = {0}, actual = {0};
            inject = NO_RESET_SWITCH;
            CHECK(udp_associate(s, &remote) == -13 && !s->udp_connected);
            CHECK(socket_name(s, true, &actual) == -107);
            inject = NONE;
            CHECK(!udp_associate(s, &remote) && s->udp_connected);
            inject = NO_RESET_SWITCH;
            CHECK(udp_associate(s, &none) == -13 && s->udp_connected);
            CHECK(!socket_name(s, true, &actual) && !memcmp(&actual, &remote, sizeof(actual)));
            inject = NONE;
            CHECK(send(s->fd, "r", 1, 0) == 1 && recv(peer, &byte, 1, 0) == 1 && byte == 'r');
            CHECK(!udp_associate(s, &none) && !s->udp_connected);
            CHECK(!socket_name(s, false, &actual) && actual.port == local.port);
            CHECK(!closesocket(peer));
        }
        static const uint8_t mapped[16] = { [10] = 0xff, 0xff, 127, 0, 0, 1 };
        static const uint8_t loop[16] = { [15] = 1 };
        CHECK(remote.family == 10 && remote.port && !remote.scope);
        CHECK(!memcmp(remote.address, v4 ? mapped : loop, sizeof(loop)));
    }
    s->closing = true;
    CHECK(monitor_remove(&c, s) == UK_SOCKET_CLOSE_PENDING);
    while (!s->close_done)
        wait_batch(&c);
    host_unlock(&c.socket_lock);
    monitor_stop(&c);
    monitor_destroy(&c);
    unregister_test_socket(&c, s);
    if (!stream) {
        *s = (struct host_socket){ .ipv6 = true };
        CHECK(!socket_open(&c, false, true, &s->fd));
        CHECK(!socket_bind(s, &local));
        CHECK(!socket_close(s->fd));
    }
    host_socket_cleanup(&c);
    printf("AFD dual-stack %s: ::1 and ::ffff:127.0.0.1 on one socket OK\n", stream ? "TCP" : "UDP");
}

static void file_irq(void *cookie, uint32_t mask)
{
    InterlockedIncrement(&delayed.irqs);
    if (mask == ((1U << UK_IRQ_SOCK) | (1U << UK_IRQ_FILE)))
        InterlockedIncrement(&combined_irqs);
    CHECK(SetEvent(cookie));
}

static BYTE read_bytes[32];
static LONG retained_io[32];

static void release_test_io(void *handle)
{
    CHECK(InterlockedExchange((LONG *)handle, 0) == 1);
}

static uk_syscall_req_t file_op(uint32_t op, uint64_t id)
{
    uk_syscall_req_t req = {
        .size = sizeof(req), .group = UK_SYSCALL_FILE, .op = op, .request_id = id
    };
    if (op == UK_HOST_FILE_OP_READ || op == UK_HOST_FILE_OP_WRITE) {
        CHECK(id < ARRAYSIZE(retained_io) && !InterlockedExchange(&retained_io[id], 1));
        req.file_buffer = (struct uk_file_buffer){ &retained_io[id], release_test_io };
        if (op == UK_HOST_FILE_OP_READ)
            req.output = &read_bytes[id];
    }
    return req;
}

static struct uk_file_completion take_file(struct host_context *ctx)
{
    struct uk_file_ring *ring = ctx->files->ring;
    uint32_t head = host_ring_load(&ring->state.head);
    uint32_t count = host_ring_load(&ring->state.tail) - head;
    CHECK(count && count <= UK_RING_CAPACITY);
    struct uk_file_completion reply = ring->entries[head % UK_RING_CAPACITY].reply;
    CHECK(!reply.data_len);
    advance(&ring->state, head);
    return reply;
}

static void wait_submitted(struct file_queue *q, unsigned expected)
{
    ULONGLONG limit = GetTickCount64() + 5000;
    for (;;) {
        host_lock(&q->lock);
        bool ready = q->inflight == expected;
        for (unsigned c = 0; c < q->chunk_count; ++c)
            for (unsigned i = 0; i < FILE_CHUNK_SLOTS; ++i)
                if (q->slot_chunks[c][i].submitting || q->slot_chunks[c][i].canceling)
                    ready = false;
        host_unlock(&q->lock);
        if (ready)
            return;
        CHECK(GetTickCount64() < limit);
        Sleep(1);
    }
}

/* OVERLAPPED.Internal can stay pending until dequeue. Observe the gated
 * test port directly without consuming a single packet or waiting on fd. */
static void wait_packets(ULONG expected)
{
    FARPROC proc = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryIoCompletion");
    NTSTATUS (NTAPI *query)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    CHECK(proc);
    memcpy(&query, &proc, sizeof(query));
    ULONGLONG limit = GetTickCount64() + 5000;
    for (;;) {
        ULONG depth;
        CHECK(NT_SUCCESS(query(mock_port, 0, &depth, sizeof(depth), NULL)));
        if (depth >= expected)
            return;
        CHECK(GetTickCount64() < limit);
        Sleep(1);
    }
}

static HANDLE keep_thread(HANDLE thread)
{
    HANDLE copy;
    CHECK(DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &copy,
                          SYNCHRONIZE, FALSE, 0));
    return copy;
}

static void stop_with_packets(struct host_context *ctx, uk_syscall_table_t *table,
                              uint64_t file, uint64_t writable, bool files_first)
{
    HANDLE consumer = keep_thread(ctx->iocp->thread);
    HANDLE network = keep_thread(ctx->initializer);
    HANDLE cookie = ctx->env.cookie;
    CHECK(SetEvent(gate));
    for (unsigned i = 0; i < DELAYED_FILES; ++i) {
        bool write = (i % 2) != 0;
        uk_syscall_req_t req = file_op(write ? UK_HOST_FILE_OP_WRITE : UK_HOST_FILE_OP_READ, 10 + i);
        req.args.file.target[0] = (struct uk_file_target){
            .target_kind = UK_HOST_FILE_TARGET_TOKEN, .token = write ? writable : file };
        req.len = 1;
        req.input = write ? "ABCDEFGH" + i : NULL;
        req.args.file.offset = 16 + i;
        CHECK(!(write ? uk_host_file_write(ctx, &req) : uk_host_file_read(ctx, &req)));
    }
    wait_submitted(ctx->files, DELAYED_FILES);
    ULONGLONG limit = GetTickCount64() + 5000;
    while (InterlockedCompareExchange(&delayed.files, 0, 0) != DELAYED_FILES) {
        CHECK(GetTickCount64() < limit);
        Sleep(1);
    }
    CHECK(uk_host_file_inspect(ctx, UK_FILE_INFLIGHT) == DELAYED_FILES);
    CHECK(!uk_host_file_inspect(ctx, UK_FILE_DONE));
    CHECK(!uk_host_file_inspect(ctx, UK_FILE_PACKETS));
    CHECK(uk_host_iocp_inspect(ctx, 3) && uk_host_socket_contexts() == 1);
    LONG irqs = InterlockedCompareExchange(&delayed.irqs, 0, 0);
    table->request_stop(ctx);
    table->detach(ctx);
    CHECK(CloseHandle(cookie));
    /* The VM is detached. Only the unfinished requests keep the port,
     * queue and original resources alive. Do not add a diagnostic pin. */
    while (InterlockedCompareExchange(&delayed.polls, 0, 0) != 1 ||
           InterlockedCompareExchange(&delayed.cancelled, 0, 0) != DELAYED_FILES) {
        CHECK(GetTickCount64() < limit);
        Sleep(1);
    }
    CHECK(uk_host_socket_contexts() == 1 && uk_host_file_inspect(ctx, UK_FILE_PACKETS) == 0);
    for (unsigned i = 0; i < DELAYED_FILES; ++i)
        CHECK(InterlockedCompareExchange(&retained_io[10 + i], 0, 0) == 1);
    CHECK(PostQueuedCompletionStatus(mock_port, 0, files_first ? RELEASE_FILES : RELEASE_AFD, NULL));
    if (files_first) {
        while (uk_host_file_inspect(ctx, UK_FILE_OBJECTS) || uk_host_file_inspect(ctx, UK_FILE_WORKERS)) {
            CHECK(GetTickCount64() < limit);
            Sleep(1);
        }
        CHECK(uk_host_file_inspect(ctx, UK_FILE_PACKETS) == DELAYED_FILES);
        CHECK(!uk_host_file_inspect(ctx, UK_FILE_INFLIGHT));
        CHECK(WaitForSingleObject(network, 0) == WAIT_TIMEOUT);
        host_lock(&ctx->socket_lock);
        CHECK(uk_afd_pending(ctx));
        host_unlock(&ctx->socket_lock);
    } else {
        CHECK(WaitForSingleObject(network, 5000) == WAIT_OBJECT_0);
        CHECK(!uk_host_iocp_inspect(ctx, 3));
        CHECK(uk_host_file_inspect(ctx, UK_FILE_INFLIGHT) == DELAYED_FILES);
        /* Both directory tokens and their two files remain live. */
        CHECK(uk_host_file_inspect(ctx, UK_FILE_OBJECTS) == 4);
    }
    CHECK(WaitForSingleObject(consumer, 0) == WAIT_TIMEOUT);
    CHECK(uk_host_socket_contexts() == 1 && ctx->iocp->port == mock_port);
    CHECK(PostQueuedCompletionStatus(mock_port, 0, files_first ? RELEASE_AFD : RELEASE_FILES, NULL));
    CHECK(WaitForSingleObject(network, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(consumer, 5000) == WAIT_OBJECT_0);
    CHECK(!uk_host_socket_contexts() && delayed.irqs == irqs);
    for (unsigned i = 0; i < DELAYED_FILES; ++i)
        CHECK(!retained_io[10 + i]);
    CHECK(CloseHandle(consumer) && CloseHandle(network));
    printf("IOCP detach: %s first, %d reads/writes, no late IRQ\n",
           files_first ? "files" : "AFD", DELAYED_FILES);
}

static void check_file_survives(struct host_context *ctx, uint64_t file, uint64_t writable)
{
    CHECK(SetEvent(gate));
    for (unsigned i = 0; i < 2; ++i) {
        uk_syscall_req_t req = file_op(i ? UK_HOST_FILE_OP_WRITE : UK_HOST_FILE_OP_READ, 10 + i);
        req.args.file.target[0] = (struct uk_file_target){
            .target_kind = UK_HOST_FILE_TARGET_TOKEN, .token = i ? writable : file };
        req.len = 1;
        req.input = i ? "z" : NULL;
        req.args.file.offset = 16;
        CHECK(!(i ? uk_host_file_write(ctx, &req) : uk_host_file_read(ctx, &req)));
        ULONGLONG limit = GetTickCount64() + 5000;
        while (!uk_host_file_inspect(ctx, UK_FILE_DONE)) {
            CHECK(GetTickCount64() < limit);
            Sleep(1);
        }
        struct uk_file_completion result = take_file(ctx);
        CHECK(result.request_id == 10 + i && result.result == 1);
        CHECK(!retained_io[10 + i]);
        if (!i)
            CHECK(read_bytes[10] == ((BYTE *)GetModuleHandleW(NULL))[16]);
    }
    CHECK(uk_host_file_inspect(ctx, UK_FILE_PACKETS) == 2);
    CHECK(uk_host_iocp_inspect(ctx, 0) == 1 && ctx->iocp->port == mock_port);
}

static uint64_t open_root(struct host_context *ctx, HANDLE event, uint64_t id)
{
    uk_syscall_req_t req = file_op(UK_HOST_FILE_OP_OPEN, 30 + id);
    req.args.file.target[0] = (struct uk_file_target){
        .target_kind = UK_HOST_FILE_TARGET_EXPORT, .token = id };
    req.args.file.flags = UK_FILE_DIRECTORY;
    CHECK(!uk_host_file_open(ctx, &req));
    CHECK(WaitForSingleObject(event, 5000) == WAIT_OBJECT_0);
    struct uk_file_completion reply = take_file(ctx);
    CHECK(reply.request_id == req.request_id && !reply.result && reply.token);
    return reply.token;
}

static void file_batch(bool writes, enum batch_case mode)
{
    file_test = true;
    memset(&delayed, 0, sizeof(delayed));
    delayed.active = mode == FILE_FIRST || mode == AFD_FIRST;
    combined = combined_irqs = cancel_calls = 0;
    CHECK(ResetEvent(gate));
    uk_syscall_table_t table;
    CHECK(!uk_host_syscalls_init(&table, sizeof(table)));
    WCHAR path[UK_FILE_MAX_PATH + 1], temp[MAX_PATH], fixture[MAX_PATH];
    char dir[UK_FILE_MAX_PATH + 1], scratch[UK_FILE_MAX_PATH + 1], name[UK_FILE_MAX_PATH + 1];
    DWORD length = GetModuleFileNameW(NULL, path, ARRAYSIZE(path));
    CHECK(length && length < ARRAYSIZE(path));
    WCHAR *leaf = wcsrchr(path, L'\\');
    CHECK(leaf);
    *leaf++ = 0;
    CHECK(WideCharToMultiByte(CP_UTF8, 0, path, -1, dir, sizeof(dir), NULL, NULL));
    length = GetTempPathW(ARRAYSIZE(temp), temp);
    CHECK(length && length < ARRAYSIZE(temp));
    CHECK(WideCharToMultiByte(CP_UTF8, 0, temp, -1, scratch, sizeof(scratch), NULL, NULL));
    uk_file_export_t roots[] = {{.id = 1, .host_path = dir, .read_only = 1},
                                {.id = 2, .host_path = scratch}};
    uk_syscall_env_t env = {
        .exports = roots, .export_count = ARRAYSIZE(roots),
        .struct_size = sizeof(env), .groups = UK_SYSCALL_SOCKET | UK_SYSCALL_FILE,
        .raise_irq = file_irq, .cookie = CreateEventW(NULL, FALSE, FALSE, NULL) };
    void *opaque;
    CHECK(env.cookie && !table.attach(&env, &opaque));
    struct host_context *ctx = opaque;
    struct uk_socket_ring events = {0};
    register_events(ctx, &events);
    static struct uk_file_ring files;
    memset(&files, 0, sizeof(files));
    files.state.armed = 1;
    uk_syscall_req_t req = file_op(UK_HOST_FILE_OP_RING, 0);
    req.output = &files;
    req.len = sizeof(files);
    CHECK(!uk_host_file_ring(ctx, &req));
    CHECK(WideCharToMultiByte(CP_UTF8, 0, leaf, -1, name, sizeof(name), NULL, NULL));
    req = file_op(UK_HOST_FILE_OP_OPEN, 1);
    req.args.file.target[0] = (struct uk_file_target){
        .target_kind = UK_HOST_FILE_TARGET_PATH, .dir_token = open_root(ctx, env.cookie, 1),
        .path = name, .path_len = strlen(name) };
    CHECK(!uk_host_file_open(ctx, &req));
    CHECK(WaitForSingleObject(env.cookie, 5000) == WAIT_OBJECT_0);
    struct uk_file_completion reply = take_file(ctx);
    CHECK(reply.request_id == 1 && !reply.result);
    uint64_t file = reply.token;
    CHECK(file && ctx->iocp);
    mock_port = ctx->iocp->port;
    uint64_t writable = 0;
    if (writes) {
        CHECK(GetTempFileNameW(temp, L"ukf", 0, fixture));
        leaf = wcsrchr(fixture, L'\\');
        CHECK(leaf && WideCharToMultiByte(CP_UTF8, 0, leaf + 1, -1, name, sizeof(name), NULL, NULL));
        req.args.file.target[0].dir_token = open_root(ctx, env.cookie, 2);
        req.request_id = 2;
        req.args.file.target[0].path_len = strlen(name);
        req.args.file.flags = UK_FILE_WRITE;
        CHECK(!uk_host_file_open(ctx, &req));
        CHECK(WaitForSingleObject(env.cookie, 5000) == WAIT_OBJECT_0);
        reply = take_file(ctx);
        CHECK(reply.request_id == 2 && !reply.result);
        writable = reply.token;
        CHECK(writable && writable != file && ctx->iocp->port == mock_port);
    }

    req = request(UK_HOST_SOCKET_OP_CREATE, 0);
    req.args.socket.type = 2;
    req.args.socket.addr.family = 2;
    CHECK(uk_host_socket_create(ctx, &req) == -115 && !req.result.socket.token);
    take(ctx, UK_HOST_SOCKET_EVENT_INIT, 0);
    CHECK(!uk_host_socket_create(ctx, &req));
    uint64_t token = req.result.socket.token;
    req = request(UK_HOST_SOCKET_OP_BIND, token);
    req.args.socket.addr = (struct uk_socket_address){ .family = 2, .address = {127, 0, 0, 1} };
    CHECK(!uk_host_socket_bind(ctx, &req));
    req = request(UK_HOST_SOCKET_OP_ARM, token);
    req.args.socket.flags = UK_SOCKET_IN;
    if (mode == NT_MISSING || mode == AFD_FAILED)
        inject = mode == NT_MISSING ? MISSING : OPEN_FAILED;
    CHECK(uk_host_socket_arm(ctx, &req) == -115);
    take(ctx, UK_HOST_SOCKET_EVENT_INIT, 0);
    struct afd_monitor *m = ctx->monitor;
    if (mode >= NT_MISSING) {
        if (mode == BAD_PROVIDER) {
            CHECK(m);
            inject = LOOP;
        } else {
            CHECK(!m);
        }
        CHECK(uk_host_socket_arm(ctx, &req) < 0);
        inject = NONE;
        check_file_survives(ctx, file, writable);
        table.detach(ctx);
        ULONGLONG until = GetTickCount64() + 5000;
        while (uk_host_socket_contexts()) {
            CHECK(GetTickCount64() < until);
            Sleep(1);
        }
        CHECK(CloseHandle(env.cookie) && DeleteFileW(fixture));
        file_test = false;
        return;
    }
    CHECK(m && m->poll == original.poll && ctx->iocp->port == mock_port);
    m->poll = track_submit;
    CHECK(!uk_host_socket_arm(ctx, &req));
    if (delayed.active) {
        stop_with_packets(ctx, &table, file, writable, mode == FILE_FIRST);
        CHECK(!host_ring_count(&files.state) && !host_ring_count(&events.state));
        HANDLE verify = CreateFileW(fixture, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        BYTE bytes[32];
        DWORD n;
        CHECK(ReadFile(verify, bytes, sizeof(bytes), &n, NULL) && n == 16 + DELAYED_FILES);
        for (unsigned i = 0; i < DELAYED_FILES; ++i)
            CHECK(bytes[16 + i] == (i % 2 ? 'A' + i : 0));
        CHECK(CloseHandle(verify) && DeleteFileW(fixture));
        delayed.active = file_test = false;
        return;
    }

    /* One immediate error yields no IOCP packet. Two cancellations race
     * the other six packets, one succeeds and one finds the I/O finished. */
    for (unsigned i = 0; i < 7; ++i) {
        bool write = writes && i != 2 && i != 3;
        req = file_op(write ? UK_HOST_FILE_OP_WRITE : UK_HOST_FILE_OP_READ, 10 + i);
        req.args.file.target[0] = (struct uk_file_target){
            .target_kind = UK_HOST_FILE_TARGET_TOKEN, .token = write ? writable : file };
        req.args.file.offset = i;
        req.len = write ? 2 : 1;
        req.input = write ? "abcdefg!" + i : NULL;
        CHECK(!(write ? uk_host_file_write(ctx, &req) : uk_host_file_read(ctx, &req)));
    }
    CHECK(WaitForSingleObject(env.cookie, 5000) == WAIT_OBJECT_0);
    reply = take_file(ctx);
    CHECK(reply.request_id == 16 && reply.result == (writes ? -28 : -13));
    wait_submitted(ctx->files, 6);
    wait_packets(5);
    for (unsigned i = 4; i <= 5; ++i) {
        req = file_op(UK_HOST_FILE_OP_CANCEL, 10 + i);
        CHECK(uk_host_file_cancel(ctx, &req) == -114);
    }
    ULONGLONG limit = GetTickCount64() + 5000;
    while (InterlockedCompareExchange(&cancel_calls, 0, 0) != 2) {
        CHECK(GetTickCount64() < limit);
        Sleep(1);
    }
    wait_submitted(ctx->files, 6);
    CHECK(!host_ring_count(&files.state) && !uk_iocp_wake(ctx));
    SOCKET fd = socket_lookup(ctx, token)->fd;
    struct sockaddr_in addr;
    int len = sizeof(addr);
    CHECK(!getsockname(fd, (struct sockaddr *)&addr, &len));
    SOCKET peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(sendto(peer, "x", 1, 0, (struct sockaddr *)&addr, len) == 1);
    wait_packets(8);
    CHECK(SetEvent(gate));
    take(ctx, UK_HOST_SOCKET_EVENT_READY, token);
    CHECK(combined == 1 && combined_irqs == 1);
    const int results[] = {1, 1, -13, 0, -125, 1};
    unsigned seen = 0;
    for (unsigned i = 0; i < ARRAYSIZE(results); ++i) {
        reply = take_file(ctx);
        uint64_t pos = reply.request_id - 10;
        CHECK(pos < ARRAYSIZE(results) && !(seen & (1U << pos)));
        seen |= 1U << pos;
        CHECK(reply.result == results[pos]);
        CHECK(!retained_io[10 + pos]);
        if (!writes && results[pos] == 1)
            CHECK(read_bytes[10 + pos] == ((BYTE *)GetModuleHandleW(NULL))[pos]);
    }
    CHECK(!host_ring_count(&files.state) && !uk_host_file_inspect(ctx, UK_FILE_INFLIGHT));
    CHECK(uk_host_file_inspect(ctx, UK_FILE_PACKETS) == 6);
    if (writes) {
        req = file_op(UK_HOST_FILE_OP_WRITE, 20);
        req.args.file.target[0] = (struct uk_file_target){
            .target_kind = UK_HOST_FILE_TARGET_TOKEN, .token = writable };
        req.args.file.flags = UK_FILE_APPEND | UK_FILE_UPDATE_POS;
        req.input = "xyz";
        req.len = 3;
        CHECK(!uk_host_file_write(ctx, &req));
        CHECK(WaitForSingleObject(env.cookie, 5000) == WAIT_OBJECT_0);
        reply = take_file(ctx);
        CHECK(reply.request_id == 20 && reply.result == 2 && reply.flags == UK_FILE_END_UNKNOWN);
        CHECK(!reply.end_offset);
        CHECK(uk_host_file_inspect(ctx, UK_FILE_PACKETS) == 6);
        for (unsigned i = 0; i < 2; ++i) {
            InterlockedExchange(&ea_error, i ? STATUS_ACCESS_DENIED : STATUS_EAS_NOT_SUPPORTED);
            req = file_op(UK_HOST_FILE_OP_CHMOD, 21 + i);
            req.args.file.target[0] = (struct uk_file_target){
                .target_kind = UK_HOST_FILE_TARGET_TOKEN, .token = writable };
            req.args.file.mode = 0600;
            CHECK(!uk_host_file_chmod(ctx, &req));
            CHECK(WaitForSingleObject(env.cookie, 5000) == WAIT_OBJECT_0);
            reply = take_file(ctx);
            CHECK(reply.request_id == 21 + i && reply.result == (i ? -13 : -95));
        }
        InterlockedExchange(&ea_error, 0);
        CHECK(uk_host_file_inspect(ctx, UK_FILE_PACKETS) == 6);
        puts("Unsupported and denied NtSetEaFile return EOPNOTSUPP and EACCES without IOCP packets");
    }
    table.detach(ctx);
    limit = GetTickCount64() + 5000;
    while (uk_host_socket_contexts()) {
        CHECK(GetTickCount64() < limit);
        Sleep(1);
    }
    CHECK(!closesocket(peer) && CloseHandle(env.cookie));
    if (writes) {
        HANDLE fd_check = CreateFileW(fixture, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        char bytes[16];
        DWORD n;
        CHECK(ReadFile(fd_check, bytes, sizeof(bytes), &n, NULL));
        CHECK(n == 8 && !memcmp(bytes, "ab\0\0\0fxy", 8));
        CHECK(CloseHandle(fd_check) && DeleteFileW(fixture));
        puts("Short IOCP and append writes, ENOSPC and lost append position OK");
    }
    file_test = false;
    puts("AFD + 6 file packets + control: one IOCP batch, both IRQ bits, 2 cancellation races OK");
}

int main(int argc, char **argv)
{
    int isolated = argc == 2 && !strcmp(argv[1], "--udp-unreachable");
    int split = argc == 2 && !strcmp(argv[1], "--split-udp");
    CHECK(argc == 1 || isolated || split);
    WSADATA data;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &data));
    gate = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(gate);
    /* Warm up Winsock and IP Helper's process-wide interface cache
     * before measuring handles. Resolve the actual IPv6 loopback index. */
    exercise(4);
    if (!isolated)
        tcp_events(RESET);
    struct sockaddr_in6 local = { .sin6_family = AF_INET6, .sin6_addr = in6addr_loopback };
    DWORD index;
    CHECK(GetBestInterfaceEx((struct sockaddr *)&local, &index) == NO_ERROR);
    CHECK(index && !socket_scope(index));
    /* The first SO_PROTOCOL_INFOW query retains a Winsock handle until
     * WSACleanup. Repeat the query on both tested sockets after baseline. */
    SOCKET probe = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(probe != INVALID_SOCKET);
    ipv6_protocol(probe, IPPROTO_UDP);
    CHECK(!closesocket(probe));
    DWORD before, after;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &before));
    if (isolated) {
        udp_reset(1);
        CHECK(accepted == received);
        CHECK(GetProcessHandleCount(GetCurrentProcess(), &after) && after == before);
        CHECK(CloseHandle(gate));
        CHECK(!WSACleanup());
        return 0;
    }
    failures();
    layered_provider();
    error_batch();
    exercise(512);
    stop_pending();
    concurrent_arm();
    file_batch(false, REGULAR);
    file_batch(true, REGULAR);
    file_batch(true, NT_MISSING);
    file_batch(true, AFD_FAILED);
    file_batch(true, BAD_PROVIDER);
    puts("IOCP file reads and writes survive missing NT entry, failed AFD open and unsupported provider");
    file_batch(true, FILE_FIRST);
    file_batch(true, AFD_FIRST);
    CHECK(socket_error_code(WSAEACCES) == -13);
    CHECK(socket_error_code(WSAEADDRINUSE) == -98);
    tcp_events(FIN);
    tcp_events(RESET);
    tcp_events(REFUSED);
    tcp_listener();
    CHECK(!socket_scope(index));
    CHECK(socket_scope(UINT32_MAX) == -19);
    dual_stack(false);
    dual_stack(true);
    if (!split)
        udp_reset(0);
    CHECK(immediate && async_count && accepted == received);
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &after));
    printf("AFD: %ld packets (%ld immediate, %ld pending), %ld mixed batches, handles %lu -> %lu\n",
           received, immediate, async_count, mixed, before, after);
    CHECK(after == before);
    CHECK(CloseHandle(gate));
    CHECK(!WSACleanup());
    return 0;
}
