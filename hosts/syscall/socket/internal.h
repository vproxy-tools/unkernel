/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "../internal.h"
#include <string.h>

#ifdef _WIN32
#include <ws2tcpip.h>
typedef int address_len_t;
int udp_consume_reset(struct host_socket *s);
#else
#include <netinet/in.h>
#include <sys/socket.h>
typedef socklen_t address_len_t;
#endif

enum {
    GUEST_PEEK = 2, GUEST_MORE = 0x8000
};

union host_address {
    struct sockaddr sa;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};

int socket_open(struct host_context *ctx, bool stream, bool ipv6, host_socket_t *out);
int socket_scope(uint32_t index);
int copy_option_int(uk_syscall_req_t *req, int value);
int socket_option(struct host_socket *s, bool set, int level, int option, int *value);
int socket_accept(host_socket_t listener, host_socket_t *out);
int socket_close(host_socket_t fd);
int socket_check(const struct host_socket *s);
void socket_cleanup(struct host_context *ctx);
int socket_last_error(void);
int socket_error_code(int code);
int tcp_poll(struct host_socket *s, uint32_t hint, uint32_t *mask);
int tcp_sample(struct host_socket *s, uint32_t hint, uint32_t *mask);
uint32_t tcp_interest(struct host_socket *s, uint32_t mask);
int tcp_call(struct host_socket *s, uint32_t op, uk_syscall_req_t *req);
int udp_associate(struct host_socket *s, const struct uk_socket_address *peer);
int udp_poll(struct host_socket *s, uint32_t hint, uint32_t *mask);
int udp_call(struct host_context *ctx, struct host_socket *s, uint32_t op, uk_syscall_req_t *req);
address_len_t native_address(union host_address *out, const struct host_socket *s,
                             const struct uk_socket_address *a);
int export_address(struct uk_socket_address *out, const struct host_socket *s,
                   const union host_address *addr, address_len_t len);
int socket_bind(struct host_socket *s, const struct uk_socket_address *a);
int socket_name(struct host_socket *s, bool peer, struct uk_socket_address *out);

int socket_header(struct host_context *ctx, const uk_syscall_req_t *req, uint32_t op);
struct host_socket *socket_lookup(struct host_context *ctx, uint64_t token);
int socket_start_provider(struct host_context *ctx, bool stream, bool ipv6);
int socket_snapshot(struct host_context *ctx, struct host_socket *s,
                    struct uk_socket_result *out, uint32_t blocked);

/* Event callbacks and subscription updates hold socket_lock. Raise the
 * coalesced IRQ after dropping it, once per batch of completions. */
void socket_ready(struct host_context *ctx, struct host_socket *s, uint32_t mask);
void socket_enqueue(struct host_context *ctx, struct host_socket *s);
void socket_unqueue(struct host_context *ctx, struct host_socket *s);
void socket_forget(struct host_context *ctx, struct host_socket *s);
void socket_closed(struct host_context *ctx, struct host_socket *s);
void socket_fault(struct host_context *ctx, struct host_socket *s, int error);
void socket_notify(struct host_context *ctx);

int monitor_start(struct host_context *ctx);
int monitor_update(struct host_context *ctx, struct host_socket *s, uint32_t want);
int monitor_remove(struct host_context *ctx, struct host_socket *s);
void monitor_stop(struct host_context *ctx);
void monitor_destroy(struct host_context *ctx);

#ifndef _WIN32
struct posix_monitor {
    int queue, wake, failure;
    pthread_t thread;
};

struct posix_event {
    uint64_t token;
    uint32_t mask;
};

int monitor_init(struct posix_monitor *m);
int monitor_wait(struct posix_monitor *m, struct posix_event *events);
#endif
