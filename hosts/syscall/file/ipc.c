/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "internal.h"
#include "../native.h"
#include "uk_runtime_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

/* File-only VMs have no IP socket provider. One edge-triggered monitor
 * wakes the guest through the file IRQ, even with networking disabled.
 * The guest samples readiness after enrolling. Events carry no state that
 * could be applied to a recycled descriptor. All calls use nonblocking fds. */
struct endpoint {
    struct host_node node;
    struct endpoint *next, **prev;
    int fd, parent;
    bool fifo, watched;
    struct sockaddr_un bound;
    char guest[108];
};

struct ipc_monitor {
    int queue, stop;
    struct host_map endpoints;
    struct endpoint *ready;
};

static void unqueue(struct endpoint *e)
{
    if (e->prev) {
        *e->prev = e->next;
        if (e->next)
            e->next->prev = e->prev;
        e->prev = NULL;
    }
}

static void *monitor(void *arg)
{
    struct file_queue *q = arg;
    struct ipc_monitor *m = q->ipc;
    struct epoll_event batch[64];
    for (;;) {
        int n = epoll_wait(m->queue, batch, 64, -1);
        if (n < 0 && errno == EINTR)
            continue;
        host_lock(&q->lock);
        if (n < 0 || q->stopping) {
            host_unlock(&q->lock);
            break;
        }
        bool notify = !m->ready;
        for (int i = 0; i < n; i++) {
            struct endpoint *e = host_find(&m->endpoints, batch[i].data.u64);
            if (e && !e->prev) {
                if (m->ready)
                    m->ready->prev = &e->next;
                e->next = m->ready;
                e->prev = &m->ready;
                m->ready = e;
            }
        }
        notify &= m->ready != NULL;
        host_unlock(&q->lock);
        if (notify)
            socket_notify_with(q->ctx, true);
    }
    host_put(q->ctx);
    return NULL;
}

static int start(struct file_queue *q)
{
    struct ipc_monitor *m = q->ipc;
    if (m->queue >= 0)
        return 0;
    m->queue = epoll_create1(EPOLL_CLOEXEC);
    if (m->queue < 0)
        return -errno;
    m->stop = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN};
    int err;
    if (m->stop < 0 || epoll_ctl(m->queue, EPOLL_CTL_ADD, m->stop, &ev)) {
        err = errno;
    } else {
        pthread_t tid;
        host_retain(q->ctx);
        err = pthread_create(&tid, NULL, monitor, q);
        if (!err) {
            pthread_detach(tid);
            return 0;
        }
        host_put(q->ctx);
    }
    if (m->stop >= 0)
        close(m->stop);
    close(m->queue);
    m->queue = -1;
    return -err;
}

void file_ipc_stop(struct file_queue *q)
{
    if (q->ipc && q->ipc->queue >= 0)
        while (eventfd_write(q->ipc->stop, 1) < 0 && errno == EINTR) {}
}

static void drop(struct file_queue *q, struct endpoint *e)
{
    unqueue(e);
    host_remove(&q->ipc->endpoints, &e->node);
    if (e->watched)
        epoll_ctl(q->ipc->queue, EPOLL_CTL_DEL, e->fd, NULL);
    if (e->parent >= 0)
        close(e->parent);
    close(e->fd);
    host_release(q->ctx, 1);
    free(e);
}

void file_ipc_destroy(struct file_queue *q)
{
    struct ipc_monitor *m = q->ipc;
    if (!m)
        return;
    while (m->endpoints.first)
        drop(q, (struct endpoint *)m->endpoints.first);
    if (m->queue >= 0) {
        close(m->stop);
        close(m->queue);
    }
    free(m->endpoints.buckets);
    free(m);
}

static int64_t add(struct file_queue *q, int fd, bool fifo)
{
    if (fd < 0)
        return -errno;
    struct endpoint *e = calloc(1, sizeof(*e));
    uint64_t token;
    int rc = e ? host_reserve(q->ctx, 1, &token) : -ENOMEM;
    if (rc) {
        free(e);
        close(fd);
        return rc;
    }
    e->fd = fd;
    e->parent = -1;
    e->fifo = fifo;
    host_insert(&q->ipc->endpoints, &e->node, token);
    return (int64_t)token;
}

static int observe(struct file_queue *q, struct endpoint *e)
{
    if (!e->watched) {
        int rc = start(q);
        if (rc)
            return rc;
        struct epoll_event ev = {
            .events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLPRI | EPOLLET,
            .data.u64 = e->node.key
        };
        if (epoll_ctl(q->ipc->queue, EPOLL_CTL_ADD, e->fd, &ev))
            return -errno;
        e->watched = true;
    }
    struct pollfd p = {.fd = e->fd, .events = POLLIN | POLLOUT | POLLRDHUP | POLLPRI};
    return poll(&p, 1, 0) < 0 ? -errno : p.revents;
}

/* A FIFO write must signal the guest only. Preserve both the embedding
 * thread's mask and any signal that was already pending. */
static ssize_t fifo_write(int fd, const void *data, size_t len)
{
    sigset_t mask, old, pending;
    sigemptyset(&mask);
    sigaddset(&mask, SIGPIPE);
    int rc = pthread_sigmask(SIG_BLOCK, &mask, &old);
    if (rc)
        return -rc;
    sigpending(&pending);
    ssize_t n = write(fd, data, len);
    if (n < 0) {
        n = -errno;
        if (n == -EPIPE && !sigismember(&pending, SIGPIPE))
            while (sigtimedwait(&mask, NULL, &(struct timespec){0}) < 0 && errno == EINTR) {}
    }
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return n;
}

/* The path snapshot was validated by the same code as ordinary file
 * requests. Never pass a guest-supplied path to bind/connect directly.
 * Pin the final socket too, so replacement cannot redirect a connect. */
static int64_t addressed(struct file_queue *q, struct endpoint *e, uk_syscall_req_t *r)
{
    struct uk_file_target *t = r->args.file.target;
    if (t->target_kind != UK_HOST_FILE_TARGET_PATH)
        return -EINVAL;
    int rc = file_validate_target(t, UK_HOST_FILE_OP_STAT);
    if (rc)
        return rc;
    struct file_object *dir = host_find(&q->objects, t->dir_token);
    if (!dir || !dir->published || dir->closing || !dir->directory)
        return -EBADF;
    bool create = r->op == UK_IPC_BIND || r->op == UK_IPC_MKFIFO;
    if (create && dir->root->read_only)
        return -EROFS;
    const char *leaf = t->path;
    int base = dir->fd, pin = -1;
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    rc = file_pin_parent(q, &base, &leaf, UK_HOST_FILE_OP_STAT, 0);
    if (rc)
        goto out;
    if (r->op == UK_IPC_MKFIFO) {
        if (mkfifoat(base, leaf, dir->root->rootless_map ? 0600 : r->args.file.mode & 0777))
            rc = -errno;
    } else if (r->op == UK_IPC_BIND) {
        if (e->parent >= 0 || r->len != sizeof(e->guest)) {
            rc = -EINVAL;
            goto out;
        }
        pin = fcntl(base, F_DUPFD_CLOEXEC, 3);
        if (pin < 0) {
            rc = -errno;
            goto out;
        }
        int n = snprintf(a.sun_path, sizeof(a.sun_path), "/proc/%d/fd/%d/%s", getpid(), pin, leaf);
        /* A procfs prefix can make an otherwise legal sun_path too long.
         * Publish a short sibling without ever replacing the destination. */
        bool move = n < 0 || (size_t)n >= sizeof(a.sun_path);
        char temp[40];
        if (move) {
            snprintf(temp, sizeof(temp), ".uk-%d-%llx", getpid(), (unsigned long long)e->node.key);
            snprintf(a.sun_path, sizeof(a.sun_path), "/proc/%d/fd/%d/%s", getpid(), pin, temp);
        }
        if (bind(e->fd, (void *)&a, sizeof(a))) {
            rc = -errno;
            goto out;
        }
        if (move && renameat2(pin, temp, pin, leaf, RENAME_NOREPLACE)) {
            rc = errno == EEXIST ? -EADDRINUSE : -errno;
            unlinkat(pin, temp, 0);
            goto out;
        }
        e->bound = a;
        e->parent = pin;
        pin = -1;
        memcpy(e->guest, r->output, sizeof(e->guest));
    } else {
        struct stat st;
        pin = openat(base, leaf, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (pin < 0 || fstat(pin, &st)) {
            rc = -errno;
            goto out;
        }
        if (!S_ISSOCK(st.st_mode)) {
            rc = S_ISLNK(st.st_mode) ? -ELOOP : -ECONNREFUSED;
            goto out;
        }
        snprintf(a.sun_path, sizeof(a.sun_path), "/proc/self/fd/%d", pin);
        if (r->op == UK_IPC_CONNECT)
            rc = connect(e->fd, (void *)&a, sizeof(a));
        else
            rc = sendto(e->fd, r->output, r->len, MSG_DONTWAIT | MSG_NOSIGNAL,
                        (void *)&a, sizeof(a));
        if (rc < 0)
            rc = -errno;
    }
    if (!rc && create)
        file_ipc_mode(dir->root, base, leaf, r);
out:
    if (pin >= 0)
        close(pin);
    if (base != dir->fd) {
        close(base);
        host_release(q->ctx, 1);
    }
    return rc;
}

static int64_t receive(struct file_queue *q, struct endpoint *e, uk_syscall_req_t *r)
{
    struct uk_ipc_address *out = r->output;
    if (r->len < sizeof(*out))
        return -EINVAL;
    struct sockaddr_un a = {0};
    struct iovec v = {out + 1, r->len - sizeof(*out)};
    struct msghdr msg = {.msg_name = &a, .msg_namelen = sizeof(a), .msg_iov = &v, .msg_iovlen = 1};
    ssize_t n;
    if (r->op == UK_IPC_PEER)
        n = getpeername(e->fd, (void *)&a, &msg.msg_namelen);
    else
        n = recvmsg(e->fd, &msg, MSG_DONTWAIT | (r->args.file.flags & (MSG_TRUNC | MSG_PEEK)));
    if (n < 0)
        return -errno;
    /* No control buffer. Linux discards rights and sets MSG_CTRUNC. */
    memset(out, 0, sizeof(*out));
    out->flags = msg.msg_flags;
    if (a.sun_path[0]) {
        const char *name = a.sun_path;
        for (struct host_node *p = q->ipc->endpoints.first; p; p = p->next) {
            struct endpoint *peer = (struct endpoint *)p;
            if (!memcmp(peer->bound.sun_path, name, sizeof(a.sun_path))) {
                name = peer->guest;
                break;
            }
        }
        memcpy(out->path, name, sizeof(out->path));
    }
    return n;
}

static int64_t dispatch(struct file_queue *q, uk_syscall_req_t *r)
{
    int arg = r->args.file.mode;
    struct ipc_monitor *m = q->ipc;
    if (r->op == UK_IPC_DRAIN) {
        size_t n = 0;
        while (m && m->ready && n + sizeof(uint64_t) <= r->len) {
            memcpy((char *)r->output + n, &m->ready->node.key, sizeof(uint64_t));
            n += sizeof(uint64_t);
            unqueue(m->ready);
        }
        return n / sizeof(uint64_t);
    }
    if (r->op == UK_IPC_MKFIFO)
        return addressed(q, NULL, r);
    if (!m) {
        m = calloc(1, sizeof(*m));
        if (!m)
            return -ENOMEM;
        m->queue = -1;
        q->ipc = m;
    }
    if (r->op == UK_IPC_SOCKET) {
        if (arg != SOCK_STREAM && arg != SOCK_DGRAM && arg != SOCK_SEQPACKET)
            return -EINVAL;
        return add(q, socket(AF_UNIX, arg | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), false);
    }
    if (r->op == UK_IPC_FIFO) {
        struct file_object *o = host_find(&q->objects, r->request_id);
        struct stat st;
        if (!o || !o->published || o->closing || fstat(o->fd, &st) || !S_ISFIFO(st.st_mode))
            return -EBADF;
        return add(q, fcntl(o->fd, F_DUPFD_CLOEXEC, 3), true);
    }
    struct endpoint *e = host_find(&m->endpoints, r->request_id);
    if (!e)
        return -EBADF;
    int fd = e->fd, rc, value;
    socklen_t len = sizeof(value);
    switch (r->op) {
    case UK_IPC_WRITER: {
        if (!e->fifo)
            return -EINVAL;
        struct pollfd p = {.fd = fd, .events = POLLIN};
        if (poll(&p, 1, 0) > 0)
            return 1;
        /* An empty FIFO returns EOF until a writer arrives, then EAGAIN.
         * tee preserves a byte racing the empty check for the real read. */
        int pair[2];
        if (pipe2(pair, O_CLOEXEC | O_NONBLOCK))
            return -errno;
        rc = tee(fd, pair[1], 1, SPLICE_F_NONBLOCK);
        if (rc < 0)
            rc = errno == EAGAIN ? 1 : -errno;
        close(pair[0]);
        close(pair[1]);
        return rc;
    }
    case UK_IPC_CLOSE:
        drop(q, e);
        return 0;
    case UK_IPC_POLL:
        return observe(q, e);
    case UK_IPC_INQ:
    case UK_IPC_OUTQ:
        return ioctl(fd, r->op == UK_IPC_INQ ? FIONREAD : TIOCOUTQ, &value) ? -errno : value;
    case UK_IPC_BIND:
    case UK_IPC_CONNECT:
        return addressed(q, e, r);
    case UK_IPC_DISCONNECT:
        rc = connect(fd, &(struct sockaddr){.sa_family = AF_UNSPEC}, sizeof(sa_family_t));
        break;
    case UK_IPC_LISTEN:
        rc = listen(fd, arg);
        break;
    case UK_IPC_ACCEPT:
        return add(q, accept4(fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK), false);
    case UK_IPC_SHUTDOWN:
        rc = shutdown(fd, arg);
        break;
    case UK_IPC_SETOPT:
    case UK_IPC_GETOPT:
        switch (arg) {
        case SO_ERROR:
            if (r->op == UK_IPC_SETOPT)
                return -ENOPROTOOPT;
            break;
        case SO_SNDBUF: case SO_RCVBUF: case SO_RCVLOWAT:
        case SO_KEEPALIVE: case SO_REUSEADDR: case SO_REUSEPORT: case SO_BROADCAST:
            break;
        default:
            return -EOPNOTSUPP;
        }
        if (r->op == UK_IPC_GETOPT)
            return getsockopt(fd, SOL_SOCKET, arg, &value, &len) ? -errno : value;
        value = r->args.file.flags;
        rc = setsockopt(fd, SOL_SOCKET, arg, &value, sizeof(value));
        break;
    case UK_IPC_SEND:
        if (e->fifo)
            return fifo_write(fd, r->output, r->len);
        if (r->args.file.target->target_kind)
            return addressed(q, e, r);
        rc = send(fd, r->output, r->len, MSG_DONTWAIT | MSG_NOSIGNAL);
        break;
    case UK_IPC_PEER:
    case UK_IPC_RECV:
        if (!e->fifo)
            return receive(q, e, r);
        rc = read(fd, r->output, r->len);
        break;
    default:
        return -EOPNOTSUPP;
    }
    return rc < 0 ? -errno : rc;
}

int64_t uk_host_file_ipc(void *ctx, uk_syscall_req_t *r)
{
    struct file_queue *q = ((struct host_context *)ctx)->files;
    host_lock(&q->lock);
    int64_t rc = q->stopping ? -ESHUTDOWN : dispatch(q, r);
    host_unlock(&q->lock);
    return rc;
}
