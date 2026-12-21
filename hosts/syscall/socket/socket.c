/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <netinet/tcp.h>
#endif
#ifdef __linux__
#include <errno.h>
#endif
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif

static const uint8_t mapped_prefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255 };

/* Linux family numbers are wire values. Even an AF_UNSPEC disconnect
 * needs a full native address of the socket's family on Winsock. */
address_len_t native_address(union host_address *out, const struct host_socket *s,
                             const struct uk_socket_address *a)
{
    memset(out, 0, sizeof(*out));
    if (s->ipv6) {
        struct sockaddr_in6 *v6 = &out->v6;
#ifdef __APPLE__
        v6->sin6_len = sizeof(*v6);
#endif
        v6->sin6_family = a->family ? AF_INET6 : AF_UNSPEC;
        v6->sin6_port = a->port;
        v6->sin6_scope_id = a->scope;
        if (a->family == 2) {
            memcpy(v6->sin6_addr.s6_addr, mapped_prefix, sizeof(mapped_prefix));
            memcpy(v6->sin6_addr.s6_addr + 12, a->address, 4);
        } else {
            memcpy(&v6->sin6_addr, a->address, 16);
        }
        return sizeof(*v6);
    }
#ifdef __APPLE__
    out->v4.sin_len = sizeof(out->v4);
#endif
    out->v4.sin_family = a->family ? AF_INET : AF_UNSPEC;
    out->v4.sin_port = a->port;
    memcpy(&out->v4.sin_addr, a->address, 4);
    return sizeof(out->v4);
}

int export_address(struct uk_socket_address *out, const struct host_socket *s,
                   const union host_address *addr, address_len_t len)
{
    *out = (struct uk_socket_address){ .family = s->ipv6 ? 10 : 2 };
    if (s->ipv6 && len == sizeof(addr->v6) && addr->sa.sa_family == AF_INET6) {
        out->port = addr->v6.sin6_port;
        out->scope = addr->v6.sin6_scope_id;
        memcpy(out->address, &addr->v6.sin6_addr, 16);
        return 0;
    }
    if (len != sizeof(addr->v4) || addr->sa.sa_family != AF_INET)
        return -5;
    out->port = addr->v4.sin_port;
    if (s->ipv6)
        memcpy(out->address, mapped_prefix, sizeof(mapped_prefix));
    memcpy(out->address + (s->ipv6 ? 12 : 0), &addr->v4.sin_addr, 4);
    return 0;
}

int socket_name(struct host_socket *s, bool peer, struct uk_socket_address *out)
{
    union host_address addr = {0};
    address_len_t len = sizeof(addr);
    int status = peer ? getpeername(s->fd, &addr.sa, &len) : getsockname(s->fd, &addr.sa, &len);
    if (status < 0) {
        int rc = socket_last_error();
#ifdef _WIN32
        if (rc == -22 && !peer && !s->bound) {
            *out = (struct uk_socket_address){ .family = s->ipv6 ? 10 : 2 };
            return 0;
        }
#endif
        return rc;
    }
    int rc = export_address(out, s, &addr, len);
    if (!rc && !peer && out->port)
        s->bound = true;
    return rc;
}

int socket_header(struct host_context *ctx, const uk_syscall_req_t *req, uint32_t op)
{
    if (!ctx || !req || req->size != sizeof(*req) || req->group != UK_SYSCALL_SOCKET || req->op != op)
        return -22;
    return ctx->env.groups & UK_SYSCALL_SOCKET ? 0 : -95;
}

/* No payload or native socket flags are accepted by CREATE or CLOSE. */
static int validate(struct host_context *ctx, const uk_syscall_req_t *req, uint32_t op)
{
    int rc = socket_header(ctx, req, op);
    if (rc)
        return rc;
    if (req->input || req->output || req->len)
        return -22;
    const struct uk_socket_args *a = &req->args.socket;
    struct uk_socket_args allowed = {0};
    if (op == UK_HOST_SOCKET_OP_CREATE) {
        if (a->addr.family != 2 && a->addr.family != 10)
            return -97; /* EAFNOSUPPORT */
        if (a->type != 1 && a->type != 2)
            return -95; /* EOPNOTSUPP */
        if (a->protocol && a->protocol != (a->type == 1 ? 6U : 17U))
            return -93; /* EPROTONOSUPPORT */
        if (req->token)
            return -22;
        allowed.addr.family = a->addr.family;
        allowed.type = a->type;
        allowed.protocol = a->protocol;
    }
    return memcmp(&allowed, a, sizeof(allowed)) ? -22 : 0;
}

struct host_socket *socket_lookup(struct host_context *ctx, uint64_t token)
{
    return host_find(&ctx->sockets, token);
}

void socket_forget(struct host_context *ctx, struct host_socket *s)
{
    socket_unqueue(ctx, s);
#ifndef __linux__
    free(s->pending);
#endif
    host_remove(&ctx->sockets, &s->node);
#ifdef _WIN32
    free(s->afd);
#endif
    free(s);
}

/* Allocate the stable object before accepting a connection. */
static int new_socket(struct host_context *ctx, bool stream, bool ipv6,
                      const struct host_socket *listener, struct uk_socket_result *out)
{
    uint64_t token;
    int rc = host_reserve(ctx, 1, &token);
    if (rc)
        return rc;
    struct host_socket *s = calloc(1, sizeof(*s));
    if (!s)
        rc = -12;
    else if (listener)
        rc = socket_accept(listener->fd, &s->fd);
    else
        rc = socket_open(ctx, stream, ipv6, &s->fd);
    if (rc) {
        free(s);
        host_release(ctx, 1);
        return rc;
    }
    s->token = token;
    s->stream = stream;
    s->ipv6 = ipv6;
    s->bound = listener != NULL;
    s->state = listener ? TCP_CONNECTED : TCP_FRESH;
#ifdef _WIN32
    if (listener)
        s->reuseaddr = listener->reuseaddr;
#endif
    host_insert(&ctx->sockets, &s->node, token);
    ++ctx->live;
    out->token = token;
    return 0;
}

int64_t uk_host_socket_create(void *opaque, uk_syscall_req_t *req)
{
    struct host_context *ctx = opaque;
    int rc = validate(ctx, req, UK_HOST_SOCKET_OP_CREATE);
    if (rc)
        return rc;
    req->result.socket = (struct uk_socket_result){0};
    bool stream = req->args.socket.type == 1;
    bool ipv6 = req->args.socket.addr.family == 10;
    host_lock(&ctx->socket_lock);
    if (host_stopping(ctx))
        rc = -108;
    else if (!ctx->socket_ring)
        rc = -22;
    else
        rc = socket_start_provider(ctx, stream, ipv6);
    /* Report a failed warmup before permitting a fresh attempt. Reset
     * only transient errors here, never in the initializer: a descriptor
     * shortage must return EMFILE to the waiter, not spin issuing INITs. */
    if (rc == -4 || rc == -11 || rc == -12 || rc == -23 || rc == -24 || rc == -105)
        ctx->provider_state = 0;
    if (!rc)
        rc = new_socket(ctx, stream, ipv6, NULL, &req->result.socket);
    host_unlock(&ctx->socket_lock);
    return rc;
}

static int release_socket(struct host_context *ctx, struct host_socket *s)
{
    int rc = socket_close(s->fd);
    --ctx->live;
    host_release(ctx, 1);
    return rc;
}

void socket_closed(struct host_context *ctx, struct host_socket *s)
{
    if (!s->closing || s->close_done)
        return;
    release_socket(ctx, s);
    s->close_done = true;
    socket_enqueue(ctx, s);
}

int64_t uk_host_socket_close(void *opaque, uk_syscall_req_t *req)
{
    struct host_context *ctx = opaque;
    int rc = validate(ctx, req, UK_HOST_SOCKET_OP_CLOSE);
    if (rc)
        return rc;
    host_lock(&ctx->socket_lock);
    struct host_socket *s = socket_lookup(ctx, req->token);
    if (!s || s->closing) {
        rc = -9;
    } else {
        s->closing = true;
        socket_unqueue(ctx, s);
        s->edges = s->want = 0;
        rc = s->armed ? monitor_remove(ctx, s) : 0;
        if (rc != UK_SOCKET_CLOSE_PENDING) {
            int error = release_socket(ctx, s);
            socket_forget(ctx, s);
            if (!rc)
                rc = error;
        }
    }
    host_unlock(&ctx->socket_lock);
    return rc;
}

static int validate_address(struct host_socket *s, uint32_t op, const struct uk_socket_address *a)
{
    if (a->family != 2 && a->family != 10)
        return -97;
    if (!s->ipv6)
        return a->family == 2 ? 0 : -97;
    if (a->family == 2 && (s->stream || op == UK_HOST_SOCKET_OP_BIND))
        return -22;
    if (a->family == 2 || !memcmp(a->address, mapped_prefix, sizeof(mapped_prefix))) {
        if (a->scope)
            return -22;
        int only = 0;
        int rc = socket_option(s, false, IPPROTO_IPV6, IPV6_V6ONLY, &only);
        if (rc || !only)
            return rc;
        if (op == UK_HOST_SOCKET_OP_BIND)
            return -22;
        return a->family == 2 && op == UK_HOST_SOCKET_OP_CONNECT ? -97 : -101;
    }
    bool link = a->address[0] == 0xfe && (a->address[1] & 0xc0) == 0x80;
    if (!a->scope)
        return link ? -22 : 0;
    unsigned zone = a->address[1] & 15;
    if (!link && !(a->address[0] == 0xff && zone && zone < 14))
        return -22;
    return socket_scope(a->scope);
}

static int validate_io(struct host_socket *s, uint32_t op, const uk_syscall_req_t *req)
{
    const struct uk_socket_args *a = &req->args.socket;
    struct uk_socket_args allowed = {0};
    bool send_data = op == UK_HOST_SOCKET_OP_SEND;
    bool recv_data = op == UK_HOST_SOCKET_OP_RECV;
    bool input = send_data || op == UK_HOST_SOCKET_OP_SETOPT;
    bool output = recv_data || op == UK_HOST_SOCKET_OP_GETOPT;
    if ((req->input != NULL) != (input && req->len) ||
        (req->output != NULL) != (output && req->len) ||
        (!input && !output && req->len))
        return -22;
    uint32_t limit = INT32_MAX;
    if (!s->stream && recv_data)
        limit = UK_UDP_MAX_DATA;
    if (!s->stream && send_data)
        limit = s->ipv6 ? 65535 - 8 : 65535 - 20 - 8;
    if (req->len > limit)
        return -90;
    /* An entirely empty UDP address means disconnect or send to the peer.
     * The final comparison still checks the port, scope and address bytes. */
    bool optional = !s->stream && (op == UK_HOST_SOCKET_OP_CONNECT || send_data);
    if (op == UK_HOST_SOCKET_OP_BIND || (op == UK_HOST_SOCKET_OP_CONNECT && s->stream) ||
        (optional && a->addr.family)) {
        int rc = validate_address(s, op, &a->addr);
        if (rc)
            return rc;
        if (send_data && !a->addr.port)
            return -22;
        allowed.addr.family = a->addr.family;
        allowed.addr.port = a->addr.port;
        if (a->addr.family == 10)
            allowed.addr.scope = a->addr.scope;
        memcpy(allowed.addr.address, a->addr.address, a->addr.family == 10 ? 16 : 4);
    }
    if (op == UK_HOST_SOCKET_OP_LISTEN) {
        if (a->value < 0 || a->value > INT32_MAX)
            return -22;
        allowed.value = a->value;
    }
    if (op == UK_HOST_SOCKET_OP_GETNAME || op == UK_HOST_SOCKET_OP_SHUTDOWN) {
        if (a->value < 0 || a->value > (op == UK_HOST_SOCKET_OP_GETNAME ? 1 : 2))
            return -22;
        allowed.value = a->value;
    }
    if (op == UK_HOST_SOCKET_OP_GETOPT || op == UK_HOST_SOCKET_OP_SETOPT) {
        allowed.protocol = a->protocol;
        allowed.option = a->option;
    }
    if (send_data || recv_data) {
        uint32_t mask = recv_data ? GUEST_PEEK : (s->stream ? 0 : GUEST_MORE);
        if (a->flags & ~mask)
            return -95;
        allowed.flags = a->flags;
    }
    return memcmp(a, &allowed, sizeof(allowed)) ? -22 : 0;
}

static int copy_option(uk_syscall_req_t *req, const void *data, size_t size)
{
    size_t n = req->len < size ? (size_t)req->len : size;
    if (n)
        memcpy(req->output, data, n);
    req->result.socket.copied = (uint32_t)n;
    return 0;
}

int copy_option_int(uk_syscall_req_t *req, int value)
{
    return copy_option(req, &value, sizeof(value));
}

/* Linux linger is two 32-bit integers, including on Winsock hosts.
 * Never let close block the vCPU or monitor waiting for a peer. */
static int linger_option(struct host_socket *s, bool set, uk_syscall_req_t *req)
{
    struct { int32_t on, seconds; } mode = {0};
    if (set) {
        if (req->len < sizeof(mode))
            return -22;
        memcpy(&mode, req->input, sizeof(mode));
        if (mode.on && mode.seconds)
            return -95;
    }
    int enabled = !!mode.on;
#ifndef __linux__
    if (!s->stream) /* UDP has no abortive close. */
        return set ? 0 : copy_option(req, &mode, sizeof(mode));
#endif
    int rc = socket_option(s, set, SOL_SOCKET, SO_LINGER, &enabled);
    if (rc || set)
        return rc;
    mode.on = !!enabled;
    return copy_option(req, &mode, sizeof(mode));
}

/* An ignored hint never reports a feature as enabled. */
static int ignored_int(uk_syscall_req_t *req, bool set, int min, int max)
{
    int value;
    if (!set)
        return copy_option_int(req, 0);
    if (req->len < sizeof(value))
        return -22;
    memcpy(&value, req->input, sizeof(value));
    return value < min || value > max ? -22 : 0;
}

#ifdef __linux__
/* Policy belongs to the embedding host. Only exclude operations that
 * cannot use our one-way byte buffer or would bypass guest-owned state.
 * In particular, getsockopt receives capacity but no input selectors. */
static bool linux_flat_option(int level, int name, bool set)
{
    switch (level) {
    case SOL_SOCKET:
        switch (name) {
        case SO_ERROR: case SO_LINGER: case SO_RCVLOWAT:
        case SO_RCVTIMEO: case SO_SNDTIMEO: case 66: case 67: /* new timeouts */
            return false; /* pending error, close and wait paths */
        case SO_ATTACH_FILTER: /* GET_FILTER counts instructions, not bytes */
            return false;
        case SO_ATTACH_BPF: case SO_ATTACH_REUSEPORT_CBPF:
        case SO_ATTACH_REUSEPORT_EBPF: case 76: /* SO_PASSPIDFD */
            return !set; /* guest pointer or descriptor */
        case 77: /* SO_PEERPIDFD */
            return set;
        default:
            return true;
        }
    case IPPROTO_TCP:
        return set || (name != TCP_ZEROCOPY_RECEIVE && name != 41 /* TCP_AO_GET_KEYS */);
    case IPPROTO_IP:
        if (name == IP_RECVERR || name == 26 /* IP_RECVERR_RFC4884 */)
            return false; /* kwsock owns the error queue */
        if (set)
            return name != 64; /* IPT_SO_SET_REPLACE embeds a counters pointer */
        return name != IP_MSFILTER && name != MCAST_MSFILTER &&
               !(name >= 64 && name <= 67) && /* IPT_SO_GET_* */
               name != 83 && /* SO_IP_SET */
               !(name >= 1154 && name <= 1156); /* IP_VS_SO_GET_SERVICES/SERVICE/DESTS */
    case IPPROTO_IPV6:
        if (name == IPV6_RECVERR || name == 31 /* IPV6_RECVERR_RFC4884 */)
            return false;
        if (set)
            return name != 64 && /* IP6T_SO_SET_REPLACE */
                   name != IPV6_ADDRFORM; /* guest socket retains its address family */
        return name != MCAST_MSFILTER && name != 32 /* IPV6_FLOWLABEL_MGR */ &&
               name != 64 && name != 65 && name != 68 && name != 69; /* IP6T_SO_GET_* */
    default:
        return true;
    }
}
#endif

static int option_call(struct host_context *ctx, struct host_socket *s,
                       uint32_t op, uk_syscall_req_t *req)
{
    bool set = op == UK_HOST_SOCKET_OP_SETOPT;
    int level = (int)req->args.socket.protocol, name = (int)req->args.socket.option;
    /* SO_ERROR shares the pending error with connect, send and recv. */
    if (level == 1 && name == 4) {
        if (set)
            return -92;
        return s->stream ? tcp_call(s, op, req) : udp_call(ctx, s, op, req);
    }
    if (level == 1 && name == 13)
        return linger_option(s, set, req);
    /* GRO without the segment-size cmsg would merge datagram boundaries. */
    if (level == 17 && name == 104 && !s->stream)
        return ignored_int(req, set, INT32_MIN, INT32_MAX);
#ifdef __linux__
    if (!linux_flat_option(level, name, set))
        return -ENOPROTOOPT;
    socklen_t len = (socklen_t)req->len;
    if (set)
        return setsockopt(s->fd, level, name, req->input, len) ? -errno : 0;
    if (getsockopt(s->fd, level, name, req->output, &len))
        return -errno;
    if (len > req->len)
        return -EIO;
    req->result.socket.copied = len;
    return 0;
#else
    /* Map Linux option numbers only where they differ from the host ABI. */
    int native_level, option;
    if (level == 1) {
        native_level = SOL_SOCKET;
        switch (name) {
        case 2:
            if (!s->stream) /* UDP reuse can change datagram ownership. */
                return -92;
            option = SO_REUSEADDR;
            break;
#if !defined(__APPLE__) || !TARGET_OS_IOS
        case 6: /* iOS requires a managed entitlement for LAN broadcasts. */
            if (s->stream)
                return -92;
            option = SO_BROADCAST;
            break;
#endif
        case 7: option = SO_SNDBUF; break;
        case 8: option = SO_RCVBUF; break;
        case 9:
            if (!s->stream)
                return ignored_int(req, set, INT32_MIN, INT32_MAX);
            option = SO_KEEPALIVE;
            break;
        case 53: /* SO_CNX_ADVICE is write-only. */
            return set ? ignored_int(req, true, INT32_MIN, INT32_MAX) : -92;
        case 14: /* SO_BSDCOMPAT */
        case 40: /* SO_RXQ_OVFL */
            return ignored_int(req, set, INT32_MIN, INT32_MAX);
        case 46: /* SO_BUSY_POLL */
            return ignored_int(req, set, 0, INT32_MAX);
        default:
            return -92;
        }
    } else if (level == 6 && s->stream) {
        if (name == 17) /* TCP_THIN_DUPACK */
            return ignored_int(req, set, 0, 1);
        if (name == 3 || name == 12) /* TCP_CORK, TCP_QUICKACK */
            return ignored_int(req, set, INT32_MIN, INT32_MAX);
        if (name != 1)
            return -92;
        native_level = IPPROTO_TCP;
        option = TCP_NODELAY;
    } else if (level == 41 && name == 26 && s->ipv6) {
        if (set && s->bound)
            return -22;
        native_level = IPPROTO_IPV6;
        option = IPV6_V6ONLY;
    } else {
        return -92;
    }

    bool buffer = level == 1 && (name == 7 || name == 8);
    int value = 0;
    if (set) {
        if (req->len < sizeof(value))
            return -22;
        memcpy(&value, req->input, sizeof(value));
        if (buffer && value < 0)
            return -22;
        if (!buffer)
            value = !!value;
    }
    int rc = socket_option(s, set, native_level, option, &value);
    return rc || set ? rc : copy_option_int(req, buffer ? value : !!value);
#endif
}

static int socket_io(struct host_context *ctx, struct host_socket *s,
                     uint32_t op, uk_syscall_req_t *req)
{
    int rc = validate_io(s, op, req);
    if (rc)
        return rc;
    if (op == UK_HOST_SOCKET_OP_BIND)
        return socket_bind(s, &req->args.socket.addr);
    if (op == UK_HOST_SOCKET_OP_GETOPT || op == UK_HOST_SOCKET_OP_SETOPT)
        return option_call(ctx, s, op, req);
    if (op == UK_HOST_SOCKET_OP_ACCEPT && s->stream) {
        if (s->state != TCP_LISTENING)
            return -22;
        return new_socket(ctx, true, s->ipv6, s, &req->result.socket);
    }
    if (op == UK_HOST_SOCKET_OP_GETNAME && !req->args.socket.value)
        return socket_name(s, false, &req->result.socket.addr);
    if (s->stream)
        return tcp_call(s, op, req);
    return udp_call(ctx, s, op, req);
}

/* Use only the operation fixed by the registered entry point. The lock
 * excludes close and serializes probes with the corresponding receive. */
static int socket_call(struct host_context *ctx, uk_syscall_req_t *req, uint32_t op)
{
    int rc = socket_header(ctx, req, op);
    if (rc)
        return rc;
    req->result.socket = (struct uk_socket_result){0};
    host_lock(&ctx->socket_lock);
    struct host_socket *s = socket_lookup(ctx, req->token);
    if (!s || s->closing)
        rc = -9;
    else {
        if (host_stopping(ctx))
            rc = -108;
        else if (s->fault)
            rc = s->fault;
        else
            rc = socket_io(ctx, s, op, req);
        if (s->armed || s->state == TCP_LISTENING) {
            uint32_t blocked = 0;
            if (rc == -11 && (op == UK_HOST_SOCKET_OP_RECV || op == UK_HOST_SOCKET_OP_ACCEPT))
                blocked = UK_SOCKET_IN;
            if (rc == -11 && op == UK_HOST_SOCKET_OP_SEND)
                blocked = UK_SOCKET_OUT;
            socket_snapshot(ctx, s, &req->result.socket, blocked);
        }
    }
    host_unlock(&ctx->socket_lock);
    socket_notify(ctx);
    return rc;
}

#define SOCKET_CALL(name, op) \
    int64_t uk_host_socket_##name(void *ctx, uk_syscall_req_t *req) \
    { return socket_call(ctx, req, UK_HOST_SOCKET_OP_##op); }

SOCKET_CALL(accept, ACCEPT)
SOCKET_CALL(bind, BIND)
SOCKET_CALL(listen, LISTEN)
SOCKET_CALL(connect, CONNECT)
SOCKET_CALL(getname, GETNAME)
SOCKET_CALL(shutdown, SHUTDOWN)
SOCKET_CALL(send, SEND)
SOCKET_CALL(recv, RECV)
SOCKET_CALL(readable_bytes, READABLE_BYTES)
SOCKET_CALL(getopt, GETOPT)
SOCKET_CALL(setopt, SETOPT)

int32_t uk_host_socket_connect_count(void *opaque, uint64_t token)
{
    struct host_context *ctx = opaque;
    if (!ctx)
        return -22;
    host_lock(&ctx->socket_lock);
    struct host_socket *s = socket_lookup(ctx, token);
    int count = s && !s->closing ? s->connect_count : -9;
    host_unlock(&ctx->socket_lock);
    return count;
}

int32_t uk_host_socket_inspect(void *opaque, uint64_t token)
{
    struct host_context *ctx = opaque;
    if (!ctx)
        return -22;
    int rc = 0;
    host_lock(&ctx->socket_lock);
    if (token) {
        struct host_socket *s = socket_lookup(ctx, token);
        rc = s && !s->closing ? socket_check(s) : -9;
    }
    if (!rc)
        rc = ctx->live;
    host_unlock(&ctx->socket_lock);
    return rc;
}

void host_socket_cleanup(struct host_context *ctx)
{
    while (ctx->sockets.first) {
        struct host_socket *s = (struct host_socket *)ctx->sockets.first;
        if (!s->close_done)
            release_socket(ctx, s);
        socket_forget(ctx, s);
    }
    free(ctx->sockets.buckets);
    socket_cleanup(ctx);
#ifndef __linux__
    free(ctx->udp_packet);
#endif
}
