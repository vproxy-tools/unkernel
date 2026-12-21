/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "uk_host_syscall.h"
#include <stdbool.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
typedef SOCKET host_socket_t;
typedef SRWLOCK host_mutex_t;
typedef HANDLE host_thread_t;
typedef CONDITION_VARIABLE host_cond_t;
#define HOST_MUTEX_INIT SRWLOCK_INIT
static inline int host_mutex_init(host_mutex_t *m) { InitializeSRWLock(m); return 0; }
static inline void host_mutex_destroy(host_mutex_t *m) { (void)m; }
static inline void host_lock(host_mutex_t *m) { AcquireSRWLockExclusive(m); }
static inline void host_unlock(host_mutex_t *m) { ReleaseSRWLockExclusive(m); }
#else
#include <pthread.h>
typedef int host_socket_t;
typedef pthread_mutex_t host_mutex_t;
typedef pthread_t host_thread_t;
typedef pthread_cond_t host_cond_t;
#define HOST_MUTEX_INIT PTHREAD_MUTEX_INITIALIZER
static inline int host_mutex_init(host_mutex_t *m) { return pthread_mutex_init(m, NULL); }
static inline void host_mutex_destroy(host_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void host_lock(host_mutex_t *m) { pthread_mutex_lock(m); }
static inline void host_unlock(host_mutex_t *m) { pthread_mutex_unlock(m); }
#endif

/* The guest runs concurrently even in a single-vCPU VM. Use real
 * inter-thread barriers, including for the two wakeup handshakes. */
static inline uint32_t host_ring_load(const uint32_t *word)
{
#ifdef _WIN32
    return (uint32_t)InterlockedCompareExchange((volatile LONG *)word, 0, 0);
#else
    return __atomic_load_n(word, __ATOMIC_ACQUIRE);
#endif
}

static inline uint32_t host_ring_exchange(uint32_t *word, uint32_t value)
{
#ifdef _WIN32
    return (uint32_t)InterlockedExchange((volatile LONG *)word, (LONG)value);
#else
    return __atomic_exchange_n(word, value, __ATOMIC_SEQ_CST);
#endif
}

static inline bool host_ring_valid(const uk_syscall_req_t *req, size_t bytes)
{
    const struct uk_ring_state *state = req->output;
    return state && !((uintptr_t)state & 7) && req->len == bytes &&
           host_ring_load(&state->head) == host_ring_load(&state->tail) &&
           !host_ring_load(&state->waiting) && host_ring_load(&state->armed) == 1;
}

static inline unsigned host_ring_count(const struct uk_ring_state *state)
{
    return host_ring_load(&state->tail) - host_ring_load(&state->head);
}

static inline bool host_ring_space(struct uk_ring_state *state, uint32_t *tail)
{
    *tail = host_ring_load(&state->tail);
    if (*tail - host_ring_load(&state->head) < UK_RING_CAPACITY)
        return true;
    /* Pair with the consumer's head publication and waiting recheck. */
    host_ring_exchange(&state->waiting, 1);
    if (*tail - host_ring_load(&state->head) >= UK_RING_CAPACITY)
        return false;
    host_ring_exchange(&state->waiting, 0);
    return true;
}

static inline bool host_ring_publish(struct uk_ring_state *state, uint32_t tail)
{
#ifdef _WIN32
    host_ring_exchange(&state->tail, tail + 1);
#else
    __atomic_store_n(&state->tail, tail + 1, __ATOMIC_RELEASE);
#endif
    return host_ring_exchange(&state->armed, 0) != 0;
}

/* First member of each object. Rehashing relinks nodes without moving
 * native completion records. Protected by the socket or file queue lock. */
struct host_node {
    uint64_t key;
    struct host_node *chain, *next, **back;
};

struct host_map {
    struct host_node *first, **buckets, *single;
    size_t mask, count;
};

void *host_find(struct host_map *map, uint64_t key);
void host_insert(struct host_map *map, struct host_node *node, uint64_t key);
void host_remove(struct host_map *map, struct host_node *node);

enum tcp_state { TCP_FRESH, TCP_LISTENING, TCP_CONNECTING, TCP_CONNECTED, TCP_FAILED };

struct host_socket {
    struct host_node node;
    struct host_socket *ready_prev, *ready_next;
#ifdef _WIN32
    struct afd_slot *afd;
#else
    uint32_t watching;
#endif
    uint64_t token;
    host_socket_t fd;
#ifndef __linux__
    struct udp_pending *pending;
#endif
    bool stream, ipv6, bound, udp_connected;
    bool armed, closing, close_done;
    uint64_t seq;
    uint32_t mask, interest, want, edges;
    int fault;
    enum tcp_state state;
    int pending_error, connect_error_hint, connect_count;
    bool fin, eof, shut_rd, shut_wr, reset;
#ifdef _WIN32
    bool reuseaddr;
    bool checked_endpoints, same_address;
    int bind_error;
#endif
};

struct host_context {
    uk_syscall_env_t env;
    bool stopping, monitor_running;
    uint64_t handles, handle_peak;
    unsigned refs;
    struct file_queue *files;

    host_mutex_t socket_lock;
#ifndef __linux__
    char *udp_packet; /* One full datagram shared under socket_lock. */
#endif
    struct host_map sockets;
    struct host_socket *ready_head, *ready_tail;
    int32_t live;
    void *monitor;
    host_thread_t initializer;
    host_cond_t changed;
    bool started, detaching, self_release, initial_stream, initial_ipv6;
    int provider_state, monitor_state, fail_start;
    int32_t provider_starts, monitor_starts;
    struct uk_socket_ring *socket_ring;
    bool init_pending, notifying, file_irq;
#ifdef _WIN32
    bool winsock;
    SRWLOCK iocp_lock;
    uint32_t iocp_fail, iocp_starts, iocp_files;
    struct uk_iocp *iocp;
    DWORD monitor_error;
#endif
};

int host_reserve(struct host_context *ctx, unsigned count, uint64_t *generation);
void host_release(struct host_context *ctx, unsigned count);
int32_t host_handle_peak(struct host_context *ctx);
bool host_stopping(struct host_context *ctx);
bool host_publish_monitor(struct host_context *ctx);
void host_destroy(struct host_context *ctx);
void host_retain(struct host_context *ctx);
void host_put(struct host_context *ctx);
int host_file_attach(struct host_context *ctx);
void host_file_stop(struct host_context *ctx);
void host_file_destroy(struct host_context *ctx);
void socket_notify_with(struct host_context *ctx, bool file);
bool host_socket_detach(struct host_context *ctx);
void host_socket_stop(struct host_context *ctx);
void host_socket_cleanup(struct host_context *ctx);
