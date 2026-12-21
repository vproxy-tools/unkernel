/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include <stdlib.h>
#include <string.h>

static int udp_connect(struct host_socket *s, const struct uk_socket_address *peer)
{
    int rc = udp_associate(s, peer);
    /* Disconnect can release an ephemeral port or keep the binding,
     * depending on the platform and how the socket was originally bound. */
    struct uk_socket_address local = {0};
    if (!rc && !peer->family)
        s->bound = false;
    int status = socket_name(s, false, &local);
    if (!status)
        s->bound = local.port != 0;
    return rc ? rc : status;
}

static int udp_transmit(struct host_socket *s, const struct uk_socket_address *to,
                        const char *data, int size, int flags)
{
    int n;
    if (to->family) {
        union host_address addr;
        address_len_t len = native_address(&addr, s, to);
        n = (int)sendto(s->fd, data, size, flags, &addr.sa, len);
    } else {
        n = (int)send(s->fd, data, size, flags);
    }
    if (n < 0) {
        int rc = socket_last_error();
#ifdef _WIN32
        if (rc == -104)
            rc = -111;
#endif
        /* The first send can fail after the OS assigns a port. */
        if (!s->bound) {
            struct uk_socket_address local;
            socket_name(s, false, &local);
        }
        return rc;
    }
    s->bound = true;
    return n;
}

#ifndef __linux__
/* The socket lock protects the first destination and the buffered prefix,
 * including an empty MSG_MORE send. Never retain a guest pointer. */
struct udp_pending {
    struct uk_socket_address to;
    unsigned len, capacity;
};

static int udp_finish(struct host_socket *s, int rc)
{
    free(s->pending);
    s->pending = NULL;
    return rc;
}
#endif

static int udp_send(struct host_socket *s, const uk_syscall_req_t *req)
{
    const struct uk_socket_address *to = &req->args.socket.addr;
    const char *data = req->len ? req->input : "";
    bool more = (req->args.socket.flags & GUEST_MORE) != 0;
#ifdef __linux__
    /* A preceding sendto(MSG_MORE) supplies the destination even for
     * send() on an unconnected socket. Let Linux resolve it. */
    return udp_transmit(s, to, data, (int)req->len, MSG_NOSIGNAL | (more ? MSG_MORE : 0));
#else
    struct udp_pending *p = s->pending;
    struct uk_socket_address first = *to;
    if (!p) {
        if (!to->family && !s->udp_connected)
            return -89;
        if (!more)
            return udp_transmit(s, to, data, (int)req->len, 0);
        if (!to->family) {
            int rc = socket_name(s, true, &first);
            if (rc)
                return rc;
        }
        if (!s->bound) {
            struct uk_socket_address any = { .family = s->ipv6 ? 10 : 2 };
            int rc = socket_bind(s, &any);
            if (rc)
                return rc;
        }
    }
    unsigned used = p ? p->len : 0;
    unsigned total = used + (unsigned)req->len;
    unsigned limit = s->ipv6 ? 65527 : 65507;
    if (total > limit)
        return udp_finish(s, -90);
    if (!p || total > p->capacity) {
        unsigned cap = p ? p->capacity * 2 : 256;
        if (cap < total)
            cap = total;
        if (cap > limit)
            cap = limit;
        bool initial = !p;
        struct udp_pending *next = realloc(p, sizeof(*p) + cap);
        if (!next)
            return udp_finish(s, -12);
        if (initial)
            next->to = first;
        p = s->pending = next;
        p->capacity = cap;
    }
    char *packet = (char *)(p + 1);
    memcpy(packet + used, data, (size_t)req->len);
    if (more) {
        p->len = total;
        return (int)req->len;
    }
    /* A connected Darwin socket may reject sendto even for its own peer. */
    struct uk_socket_address peer, connected = {0};
    to = &p->to;
    if (s->udp_connected && !socket_name(s, true, &peer) && !memcmp(&peer, to, sizeof(peer)))
        to = &connected;
    int rc = udp_transmit(s, to, packet, (int)total, 0);
    if (rc == -11)
        return rc; /* Retry only the unaccepted last fragment. */
    return udp_finish(s, rc < 0 ? rc : (int)req->len);
#endif
}

static int udp_receive(struct host_context *ctx, struct host_socket *s,
                       uk_syscall_req_t *req, bool probe)
{
    /* Linux autobinds on recvfrom (including PEEK), but not FIONREAD. */
    if (probe && !s->bound)
        return 0;
    int flags = probe || (req->args.socket.flags & GUEST_PEEK) ? MSG_PEEK : 0;
    char *packet = req->output;
    int capacity = (int)req->len;
#ifdef __linux__
    /* Return the original length even for a zero-capacity FIONREAD peek. */
    (void)ctx;
    flags |= MSG_TRUNC;
#else
    /* A short receive loses the original length. Probes also need the
     * whole first datagram, since FIONREAD can count the entire queue. */
    if (req->len < UK_UDP_MAX_DATA) {
        if (!ctx->udp_packet) {
            ctx->udp_packet = malloc(UK_UDP_MAX_DATA);
            if (!ctx->udp_packet)
                return -12;
        }
        packet = ctx->udp_packet;
        capacity = UK_UDP_MAX_DATA;
    }
#endif
    if (!s->bound) {
        const struct uk_socket_address any = { .family = s->ipv6 ? 10 : 2 };
        int rc = socket_bind(s, &any);
        if (rc)
            return rc;
    }
    union host_address addr = {0};
    address_len_t len = sizeof(addr);
    int n = (int)recvfrom(s->fd, packet, capacity, flags,
                          probe ? NULL : &addr.sa, probe ? NULL : &len);
    int rc = n;
    if (n < 0) {
        rc = socket_last_error();
#ifdef _WIN32
        if (rc == -104) {
            /* Peeking a Winsock reset leaves the same error in the queue. */
            rc = flags ? udp_consume_reset(s) : 0;
            if (!rc)
                rc = -111;
        }
#endif
        if (probe && (rc == -111 || rc == -104 || rc == -101 || rc == -113)) {
            s->pending_error = -rc;
            rc = 0;
        }
        if (probe && rc == -11)
            rc = 0;
    } else if (!probe) {
        struct uk_socket_result *out = &req->result.socket;
        rc = export_address(&out->addr, s, &addr, len);
        if (!rc) {
            out->packet_len = (uint32_t)n;
            out->copied = (uint32_t)n;
            if (req->len < out->packet_len)
                out->copied = (uint32_t)req->len;
#ifndef __linux__
            if (packet != req->output && out->copied)
                memcpy(req->output, packet, out->copied);
#endif
            rc = (int)out->copied;
        }
    }
    return rc;
}

int udp_call(struct host_context *ctx, struct host_socket *s, uint32_t op, uk_syscall_req_t *req)
{
    /* An application can beat the monitor after a connected send. The
     * same lock serializes native error collection, probes and delivery. */
    bool io = op == UK_HOST_SOCKET_OP_SEND || op == UK_HOST_SOCKET_OP_RECV;
    if (s->udp_connected && !s->pending_error &&
        (io || op == UK_HOST_SOCKET_OP_GETOPT || op == UK_HOST_SOCKET_OP_CONNECT ||
         op == UK_HOST_SOCKET_OP_READABLE_BYTES)) {
        uint32_t mask;
        int rc = udp_poll(s, 0, &mask);
        if (rc)
            return rc;
    }
    if (op == UK_HOST_SOCKET_OP_GETOPT || (io && s->pending_error)) {
        int error = s->pending_error;
        s->pending_error = 0;
        if (io)
            return -error;
        return copy_option_int(req, error);
    }
    switch (op) {
    case UK_HOST_SOCKET_OP_CONNECT:
        return udp_connect(s, &req->args.socket.addr);
    case UK_HOST_SOCKET_OP_GETNAME:
        return s->udp_connected ? socket_name(s, true, &req->result.socket.addr) : -107;
    case UK_HOST_SOCKET_OP_SEND:
        return udp_send(s, req);
    case UK_HOST_SOCKET_OP_RECV:
    case UK_HOST_SOCKET_OP_READABLE_BYTES:
        return udp_receive(ctx, s, req, op == UK_HOST_SOCKET_OP_READABLE_BYTES);
    default:
        return -95;
    }
}
