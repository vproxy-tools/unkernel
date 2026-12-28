/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include "uk_syscall.h"
#ifdef UK_GUEST_KWBOX
#include "uk_guest_kwbox.h"
#endif
#ifdef __linux__
#include "../../hosts/syscall/native.h"
#include <errno.h>
#include <fcntl.h>
#endif
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#ifdef UK_SHARED_KWBOX
const uint8_t *vm_shared_kwbox(uint32_t *len)
{
    *len = (uint32_t)uk_guest_kwbox_len;
    return uk_guest_kwbox;
}
#endif

/* This cookie is outside the arena. detach must disconnect its last user
 * before returning. Never call host code while holding lock. */
struct uk_syscalls {
    uk_mutex_t lock;
#ifdef _WIN32
    CONDITION_VARIABLE changed;
#else
    pthread_cond_t changed;
#endif
    enum { ATTACHING, ATTACHED, STOPPING, STOPPED, DETACHING, DETACHED } state;
    uint32_t active;
    int closed;
    uk_vm_t *vm;
    uk_syscall_table_t table;
    uk_socket_syscalls_t socket;
    uk_file_syscalls_t file;
    uk_file_export_t *exports;
    const uk_file_export_t *root;
    bool native;
    struct {
        uint64_t gpa, size;
        int bound;
    } rings[2]; /* Nonzero size reserves a range while registration runs. */
    void *ctx;
};

static void changed(struct uk_syscalls *s)
{
#ifdef _WIN32
    WakeAllConditionVariable(&s->changed);
#else
    pthread_cond_broadcast(&s->changed);
#endif
}

static void wait_for_change(struct uk_syscalls *s)
{
#ifdef _WIN32
    SleepConditionVariableSRW(&s->changed, &s->lock, INFINITE, 0);
#else
    pthread_cond_wait(&s->changed, &s->lock);
#endif
}

static void leave_callback(struct uk_syscalls *s)
{
    uk_mutex_lock(&s->lock);
    if (!--s->active && s->state != ATTACHED)
        changed(s);
    uk_mutex_unlock(&s->lock);
}

/* A stop request can wake an idle driver after the host stop callback
 * returns. Close this path separately from business dispatch, and count
 * notifications already inside user code in the detach barrier. */
int vm_begin_notify(uk_vm_t *vm)
{
    struct uk_syscalls *s = vm->syscalls;
    uk_mutex_lock(&s->lock);
    int open = !s->closed;
    if (open) {
        ++s->active;
        uk_a_inc_i32(&vm->refs);
    }
    uk_mutex_unlock(&s->lock);
    return open;
}

void vm_end_notify(uk_vm_t *vm)
{
    leave_callback(vm->syscalls);
    vm_release(vm);
}

void vm_close_notifications(uk_vm_t *vm)
{
    struct uk_syscalls *s = vm->syscalls;
    if (s) {
        uk_mutex_lock(&s->lock);
        s->closed = 1;
        uk_mutex_unlock(&s->lock);
    }
}

static void raise_irq(void *cookie, uint32_t mask)
{
    struct uk_syscalls *s = cookie;
    uk_mutex_lock(&s->lock);
    uk_vm_t *vm = s->vm;
    mask &= (s->table.socket ? 1U << UK_IRQ_SOCK : 0) |
            (s->table.file ? 1U << UK_IRQ_FILE : 0);
    if (s->state != ATTACHED || s->closed || !mask || !uk_irq_word_offset(vm)) {
        uk_mutex_unlock(&s->lock);
        return;
    }
    ++s->active;
    uk_a_inc_i32(&vm->refs); /* an idle VM can be destroyed inside notify */
    uk_mutex_unlock(&s->lock);
    uk_raise_irq_mask(vm, mask);
    leave_callback(s);
    vm_release(vm);
}

#ifdef __linux__
int vm_native_exec_fd(uk_vm_t *vm, uint64_t token)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s || !s->table.file)
        return -ENODEV;
    uk_mutex_lock(&s->lock);
    if (s->state != ATTACHED) {
        uk_mutex_unlock(&s->lock);
        return -ESHUTDOWN;
    }
    ++s->active;
    uk_mutex_unlock(&s->lock);
    int fd = uk_host_native_exec_fd(&s->table, s->ctx, token);
    leave_callback(s);
    return fd;
}

int vm_native_resolve_fd(uk_vm_t *vm, uint64_t token)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s || !s->table.file)
        return -ENODEV;
    uk_mutex_lock(&s->lock);
    if (s->state != ATTACHED) {
        uk_mutex_unlock(&s->lock);
        return -ESHUTDOWN;
    }
    ++s->active;
    uk_mutex_unlock(&s->lock);
    int fd = uk_host_native_resolve_fd(&s->table, s->ctx, token);
    leave_callback(s);
    return fd;
}

int vm_native_mmap_fd(uk_vm_t *vm, uint64_t token, int require_exec, int shared_write)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s)
        return -EBADF;
    uk_mutex_lock(&s->lock);
    if (s->state != ATTACHED) {
        uk_mutex_unlock(&s->lock);
        return -ESHUTDOWN;
    }
    ++s->active;
    uk_mutex_unlock(&s->lock);
    int fd = uk_host_native_mmap_fd(&s->table, s->ctx, token, require_exec, shared_write);
    leave_callback(s);
    return fd;
}

int vm_native_export_dir_fd(uk_vm_t *vm, uint64_t export_id)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s)
        return -EBADF;
    uk_mutex_lock(&s->lock);
    if (s->state != ATTACHED) {
        uk_mutex_unlock(&s->lock);
        return -ESHUTDOWN;
    }
    ++s->active;
    uk_mutex_unlock(&s->lock);
    int fd = -ENOENT;
    for (uint32_t i = 0; i < s->file.export_count; ++i) {
        if (s->exports[i].id == export_id && s->exports[i].host_path) {
            fd = open(s->exports[i].host_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (fd < 0)
                fd = -errno;
            break;
        }
    }
    leave_callback(s);
    return fd;
}
#endif

/* Validate and snapshot exports before the ELF loader chooses a boot ABI.
 * No provider callbacks run until the image has passed its feature checks. */
int vm_prepare_syscalls(uk_vm_t *vm, uk_config_t *cfg, const uk_syscall_table_t *table,
                        char *err, uint64_t cap)
{
    if (table->struct_size != sizeof(*table)) {
        uk_set_err(err, cap, "invalid syscall table size");
        return -1;
    }
    const uk_socket_syscalls_t *net = table->socket;
    const uk_file_syscalls_t *file = table->file;
    if ((net && net->struct_size != sizeof(*net)) || (file && file->struct_size != sizeof(*file))) {
        uk_set_err(err, cap, "invalid syscall group size");
        return -1;
    }
    if (net && !(net->create || net->accept || net->bind || net->listen || net->connect ||
                 net->getname || net->shutdown || net->send || net->recv ||
                 net->readable_bytes || net->getopt || net->setopt))
        net = NULL;
    if (file && !(file->open || file->create || file->read || file->write || file->truncate ||
                  file->fsync || file->readdir || file->stat || file->readlink || file->access ||
                  file->chmod || file->chown || file->mkdir || file->unlink || file->rename ||
                  file->chdir || file->getcwd || file->symlink))
        file = NULL;
    if (!net && !file)
        return 0;
    if (!table->attach || !table->request_stop || !table->detach ||
        (net && (!net->close || !net->arm || !net->ring)) ||
        (file && (!file->close || !file->ring || !file->cancel))) {
        uk_set_err(err, cap, "missing required syscall control callback");
        return -1;
    }

    if (file && (!file->exports || !file->export_count)) {
        uk_set_err(err, cap, "file syscalls require directory exports");
        return -1;
    }
    struct uk_syscalls *s = calloc(1, sizeof(*s));
    if (!s) {
        uk_set_err(err, cap, "cannot allocate syscall context");
        return -1;
    }
    uk_mutex_init(&s->lock);
#ifdef _WIN32
    InitializeConditionVariable(&s->changed);
#else
    if (pthread_cond_init(&s->changed, NULL) != 0) {
        uk_mutex_destroy(&s->lock);
        free(s);
        uk_set_err(err, cap, "cannot initialize syscall condition");
        return -1;
    }
#endif
    s->vm = vm;
    s->table = *table;
    if (net)
        s->socket = *net;
    if (file)
        s->file = *file;
    s->table.socket = net ? &s->socket : NULL;
    s->table.file = file ? &s->file : NULL;
    vm->syscalls = s;
    if (file) {
        s->exports = calloc(file->export_count, sizeof(*s->exports));
        if (!s->exports)
            goto bad_exports;
        for (uint32_t i = 0; i < file->export_count; ++i) {
            uk_file_export_t item = file->exports[i];
            if (!item.id || !item.host_path || !*item.host_path ||
                (item.read_only & ~UK_FILE_EXPORT_MASK))
                goto bad_exports;
            s->native |= !!(item.read_only & UK_FILE_EXPORT_NATIVE_EXEC);
            if (item.read_only & UK_FILE_EXPORT_ROOTFS) {
                if (s->root)
                    goto bad_exports;
                s->root = &s->exports[i];
                if (item.read_only & UK_FILE_EXPORT_NATIVE_EXEC) {
                    cfg->flags |= UK_CFG_FLAG_NATIVE_ONLY;
                } else {
                    if (cfg->flags & UK_CFG_FLAG_NATIVE_ONLY)
                        goto bad_exports;
#ifdef UK_GUEST_KWBOX
                    cfg->initrd_path = NULL;
                    cfg->initrd_bytes = uk_guest_kwbox;
                    cfg->initrd_len = uk_guest_kwbox_len;
#else
                    vm_free_syscalls(vm);
                    uk_set_err(err, cap, "Hybrid root requires a runtime built with AArch64 kwbox");
                    return -1;
#endif
                }
            }
            for (uint32_t j = 0; j < i; ++j)
                if (s->exports[j].id == item.id)
                    goto bad_exports;
            size_t n = strlen(item.host_path) + 1;
            char *copy = malloc(n);
            if (!copy)
                goto bad_exports;
            item.host_path = memcpy(copy, item.host_path, n);
            s->exports[i] = item;
        }
        s->file.exports = s->exports;
        if (s->native)
            cfg->flags |= UK_CFG_FLAG_NATIVE_STAGE;
    }
    return 0;

bad_exports:
    vm_free_syscalls(vm);
    uk_set_err(err, cap, "invalid or duplicate file export");
    return -1;
}

/* A guest tmpfs can request the native loader without any host exports. */
static int attach_native(uk_vm_t *vm, struct uk_boot_info *boot, char *err, uint64_t cap)
{
    struct uk_syscalls *s = vm->syscalls;
    if ((!s || !s->native) && !(vm->cfg_flags & UK_CFG_FLAG_NATIVE_STAGE))
        return 0;
#ifdef __linux__
    if (s && s->native && !uk_host_native_provider(&s->table)) {
        uk_set_err(err, cap, "native execution requires the Linux host file provider");
        return -1;
    }
    int rc = vm_native_mount(vm);
    if (rc) {
        uk_set_err(err, cap, "cannot enable native mount execution (%d)", (int)rc);
        return -1;
    }
    if (s && s->root && (vm->cfg_flags & UK_CFG_FLAG_NATIVE_ONLY)) {
        rc = vm_native_set_rootfs(vm, s->root->id,
                                  !!(s->root->read_only & UK_FILE_EXPORT_READ_ONLY));
        if (rc) {
            uk_set_err(err, cap, "cannot register native rootfs (%d)", (int)rc);
            return -1;
        }
        boot->flags |= UK_BOOT_FLAG_NATIVE_ROOTFS;
    }
    return 0;
#else
    (void)boot;
    uk_set_err(err, cap, "native execution requires a Linux host");
    return -1;
#endif
}

int vm_attach_syscalls(uk_vm_t *vm, struct uk_boot_info *boot, char *err, uint64_t cap)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s)
        return attach_native(vm, boot, err, cap);
    const uk_socket_syscalls_t *net = s->table.socket;
    const uk_file_syscalls_t *file = s->table.file;
    if ((net && !(vm->image_flags & UK_IMG_FLAG_HOST_SOCKET)) ||
        (file && !(vm->image_flags & UK_IMG_FLAG_HOST_FILE))) {
        uk_set_err(err, cap, "kernel image lacks requested syscall support");
        return -1;
    }
    if (s->root && !(vm->cfg_flags & UK_CFG_FLAG_NATIVE_ONLY)) {
        if (!(vm->image_flags & UK_IMG_FLAG_KWBOX)) {
            uk_set_err(err, cap, "kernel image lacks Hybrid kwfilefs boot support");
            return -1;
        }
        boot->flags |= UK_BOOT_FLAG_KWBOX;
    }
    uk_syscall_env_t env = {
        .struct_size = sizeof(env),
        .groups = (net ? UK_SYSCALL_SOCKET : 0) | (file ? UK_SYSCALL_FILE : 0),
        .exports = s->exports, .export_count = s->file.export_count,
        .raise_irq = raise_irq, .cookie = s
    };
    int32_t rc = s->table.attach(&env, &s->ctx);
    if (rc) {
        vm_free_syscalls(vm);
        uk_set_err(err, cap, "syscall attach failed (%d)", (int)rc);
        return -1;
    }
    if (net && net->create)
        boot->flags |= UK_BOOT_FLAG_HOST_SOCKET;
    if (file) {
        boot->flags |= UK_BOOT_FLAG_HOST_FILE;
#ifdef _WIN32
        boot->flags |= UK_BOOT_FLAG_WIDE_INO;
#endif
    }
    uk_mutex_lock(&s->lock);
    s->state = ATTACHED;
    uk_mutex_unlock(&s->lock);
    return attach_native(vm, boot, err, cap);
}

void vm_stop_syscalls(uk_vm_t *vm)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s)
        return;
    uk_mutex_lock(&s->lock);
    if (s->state == ATTACHED) {
        s->state = STOPPING;
        uk_mutex_unlock(&s->lock);
        s->table.request_stop(s->ctx);
        uk_mutex_lock(&s->lock);
        s->state = STOPPED;
        changed(s);
    }
    uk_mutex_unlock(&s->lock);
}

void vm_detach_syscalls(uk_vm_t *vm)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s)
        return;
    uk_mutex_lock(&s->lock);
    while (s->state == STOPPING || s->active || s->state == DETACHING)
        wait_for_change(s);
    if (s->state == STOPPED) {
        s->state = DETACHING;
        uk_mutex_unlock(&s->lock);
        s->table.detach(s->ctx);
        uk_mutex_lock(&s->lock);
        s->ctx = NULL;
        s->state = DETACHED;
        changed(s);
    }
    uk_mutex_unlock(&s->lock);
}

void vm_free_syscalls(uk_vm_t *vm)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s)
        return;
    vm->syscalls = NULL;
    if (s->exports) {
        for (uint32_t i = 0; i < s->file.export_count; ++i)
            free((void *)s->exports[i].host_path);
        free(s->exports);
    }
#ifndef _WIN32
    pthread_cond_destroy(&s->changed);
#endif
    uk_mutex_destroy(&s->lock);
    free(s);
}

static uk_syscall_fn socket_slot(const uk_socket_syscalls_t *ops, uint32_t op)
{
    switch (op) {
    case UK_HOST_SOCKET_OP_CREATE: return ops->create;
    case UK_HOST_SOCKET_OP_ACCEPT: return ops->create ? ops->accept : NULL;
    case UK_HOST_SOCKET_OP_CLOSE: return ops->close;
    case UK_HOST_SOCKET_OP_BIND: return ops->bind;
    case UK_HOST_SOCKET_OP_LISTEN: return ops->listen;
    case UK_HOST_SOCKET_OP_CONNECT: return ops->connect;
    case UK_HOST_SOCKET_OP_GETNAME: return ops->getname;
    case UK_HOST_SOCKET_OP_SHUTDOWN: return ops->shutdown;
    case UK_HOST_SOCKET_OP_SEND: return ops->send;
    case UK_HOST_SOCKET_OP_RECV: return ops->recv;
    case UK_HOST_SOCKET_OP_READABLE_BYTES: return ops->readable_bytes;
    case UK_HOST_SOCKET_OP_GETOPT: return ops->getopt;
    case UK_HOST_SOCKET_OP_SETOPT: return ops->setopt;
    case UK_HOST_SOCKET_OP_ARM: return ops->arm;
    case UK_HOST_SOCKET_OP_RING: return ops->ring;
    default: return NULL;
    }
}

/* All three ranges have already been bounded by the 4 GiB arena. */
static int overlap(uint64_t a, uint64_t n, uint64_t b, uint64_t m)
{
    return a < b + m && b < a + n;
}

/* The kernel owns both rings until VM teardown. Reserve the entire
 * range before releasing the registration lock: another vCPU must not
 * bind the same pages or use a ring as a payload during the callback. */
static int64_t invoke(struct uk_syscalls *s, uk_syscall_fn fn, uk_syscall_req_t *call,
                      uint64_t request, uint64_t outer)
{
    if (!fn)
        return -95;
    uint64_t irq = uk_irq_word_offset(s->vm);
    if (!irq)
        return -22;

    int file = call->group == UK_SYSCALL_FILE;
    int control = file ? call->op == UK_HOST_FILE_OP_RING : call->op == UK_HOST_SOCKET_OP_RING;
    int bind = control && call->len;
    const uint8_t *data = call->input ? call->input : call->output;
    uint64_t gpa = data ? (uint64_t)(data - s->vm->arena->base) : 0;
    size_t bytes = file ? sizeof(struct uk_host_file_req) : sizeof(struct uk_host_socket_req);
    uk_mutex_lock(&s->lock);
    int rc = 0;
    if (s->state != ATTACHED || s->closed)
        rc = -95;
    else if (bind && s->rings[file].size)
        rc = -16;
    else if (!bind && !s->rings[file].bound)
        rc = -22;
    for (unsigned i = 0; !rc && i < 2; ++i) {
        uint64_t start = s->rings[i].gpa, size = s->rings[i].size;
        if (size && (overlap(start, size, request, bytes) ||
                     overlap(start, size, outer, sizeof(struct uk_yield_req)) ||
                     (data && overlap(start, size, gpa, call->len))))
            rc = -14;
    }
    if (!rc && bind) {
        struct uk_ring_state state;
        memcpy(&state, data, sizeof(state));
        if (overlap(gpa, call->len, irq, sizeof(uint32_t)))
            rc = -14;
        else if (state.head != state.tail || state.waiting || state.armed != 1)
            rc = -22;
        else {
            s->rings[file].gpa = gpa;
            s->rings[file].size = call->len;
        }
    }
    if (rc) {
        uk_mutex_unlock(&s->lock);
        return rc;
    }
    ++s->active;
    uk_mutex_unlock(&s->lock);
    int64_t result = fn(s->ctx, call);
    if (bind) {
        uk_mutex_lock(&s->lock);
        if (!result)
            s->rings[file].bound = 1;
        else
            s->rings[file].size = 0;
        uk_mutex_unlock(&s->lock);
    }
    leave_callback(s);
    return control && result > 0 ? -5 : result;
}

static int64_t dispatch_socket(uk_vm_t *vm, struct uk_yield_req *yield)
{
    uk_arena_t *a = vm->arena;
    struct uk_host_socket_req wire;
    uint64_t gpa = yield->basic.a0;
    uint64_t outer = (uint8_t *)yield - a->base;
    if (yield->flags || yield->basic.a1 != sizeof(wire) || yield->basic.a2)
        return -22;
    if (!validate_rw_range(a, gpa, sizeof(wire)) ||
        overlap(gpa, sizeof(wire), outer, sizeof(*yield)))
        return -14;
    memcpy(&wire, a->base + gpa, sizeof(wire));
    if (wire.size != sizeof(wire) || wire.reserved)
        return -22;
    if (wire.op < UK_HOST_SOCKET_OP_CREATE || wire.op > UK_HOST_SOCKET_OP_RING)
        return -95;
    uint64_t data = wire.data_gpa, len = wire.len;
    int ring = wire.op == UK_HOST_SOCKET_OP_RING;
    int send = wire.op == UK_HOST_SOCKET_OP_SEND;
    int recv = wire.op == UK_HOST_SOCKET_OP_RECV;
    int get_opt = wire.op == UK_HOST_SOCKET_OP_GETOPT;
    int set_opt = wire.op == UK_HOST_SOCKET_OP_SETOPT;
    if ((get_opt || set_opt) && (wire.args.flags || wire.args.value))
        return -22;
    if (ring) {
        const struct uk_socket_args empty = {0};
        if ((len && (len != sizeof(struct uk_socket_ring) || (data & 7))) ||
            wire.token || memcmp(&wire.args, &empty, sizeof(empty)))
            return -22;
    } else if (len > INT32_MAX || (len && !send && !recv && !get_opt && !set_opt)) {
        return -22;
    }
    if ((!len && data) || (len && (!validate_rw_range(a, data, len) ||
        overlap(data, len, gpa, sizeof(wire)) || overlap(data, len, outer, sizeof(*yield)))))
        return -14;

    struct uk_syscalls *s = vm->syscalls;
    if (!s)
        return -95;
    uk_syscall_fn fn = socket_slot(&s->socket, wire.op);
    uk_syscall_req_t call = {
        .size = sizeof(call),
        .group = UK_SYSCALL_SOCKET, .op = wire.op, .token = wire.token,
        .input = (send || set_opt) && len ? a->base + data : NULL,
        .output = (recv || ring || get_opt) && len ? a->base + data : NULL,
        .len = len, .args.socket = wire.args
    };
    int64_t rc = invoke(s, fn, &call, gpa, outer);
    if (ring)
        return rc;
    if (rc < 0) {
        /* A failed nonblocking operation may have cleared readiness. Only
         * pass back the sequence and current mask, never a token or data. */
        if (call.result.socket.seq) {
            struct uk_socket_result state = {
                .seq = call.result.socket.seq, .mask = call.result.socket.mask
            };
            memcpy(a->base + gpa + offsetof(struct uk_host_socket_req, result),
                   &state, sizeof(state));
        }
        return rc;
    }
    if ((send && (uint64_t)rc > len) ||
        ((get_opt || set_opt) && (rc || call.result.socket.value ||
                                   call.result.socket.copied > (get_opt ? len : 0))) ||
        (recv && ((uint64_t)rc != call.result.socket.copied || (uint64_t)rc > len ||
                  call.result.socket.packet_len > INT32_MAX)))
        return -5;
    memcpy(a->base + gpa + offsetof(struct uk_host_socket_req, result),
           &call.result.socket, sizeof(wire.result));
    return rc;
}

static int file_target(uk_vm_t *vm, uint64_t request, uint64_t outer,
                       const struct uk_host_file_target *wire, struct uk_file_target *target,
                       char *snapshot, bool link_text)
{
    if (link_text != (wire->target_kind == UK_HOST_FILE_TARGET_LINK_TEXT))
        return -22;
    target->target_kind = wire->target_kind;
    if (wire->target_kind == UK_HOST_FILE_TARGET_TOKEN ||
        wire->target_kind == UK_HOST_FILE_TARGET_EXPORT) {
        if (!wire->token || wire->dir_token ||
            wire->path_len || wire->path_gpa)
            return -22;
        target->token = wire->token;
        return 0;
    }
    if ((!link_text && wire->target_kind != UK_HOST_FILE_TARGET_PATH) || wire->token)
        return -22;
    target->dir_token = wire->dir_token;
    uint64_t path = wire->path_gpa, len = wire->path_len;
    if (!len || (link_text ? wire->dir_token != 0 : !wire->dir_token))
        return -22;
    if (len > UK_FILE_MAX_PATH)
        return -36;
    if (!validate_rw_range(vm->arena, path, len) ||
        overlap(path, len, request, sizeof(struct uk_host_file_req)) ||
        overlap(path, len, outer, sizeof(struct uk_yield_req)))
        return -14;
    /* Policy callbacks and the backend must see the same pathname even
     * when a different vCPU can write to the original page. */
    memcpy(snapshot, vm->arena->base + path, (size_t)len);
    if ((!link_text && *snapshot == '/') || memchr(snapshot, 0, (size_t)len))
        return -22;
    snapshot[len] = 0;
    target->path = snapshot;
    target->path_len = len;
    return 0;
}

static int file_slot(const uk_syscall_table_t *table, uk_syscall_req_t *call, uk_syscall_fn *fn)
{
    const uk_file_syscalls_t *ops = table->file;
    const struct uk_file_target *t = &call->args.file.target[0];
    uint32_t flags = call->args.file.flags;
    int path = t->target_kind == UK_HOST_FILE_TARGET_PATH;
    if ((flags & UK_FILE_LIMIT) && call->op != UK_HOST_FILE_OP_WRITE &&
        call->op != UK_HOST_FILE_OP_TRUNCATE && call->op != UK_HOST_FILE_OP_FALLOCATE)
        return -22;
    if (t->target_kind == UK_HOST_FILE_TARGET_EXPORT) {
        if (call->op != UK_HOST_FILE_OP_OPEN || flags != UK_FILE_DIRECTORY || call->len)
            return -22;
        uint32_t i = 0;
        while (i < ops->export_count && ops->exports[i].id != t->token)
            ++i;
        if (i == ops->export_count)
            return -13;
    }
    uint64_t offset = call->args.file.offset;
    if (offset > INT64_MAX ||
        (offset && call->op != UK_HOST_FILE_OP_READ && call->op != UK_HOST_FILE_OP_WRITE &&
         call->op != UK_HOST_FILE_OP_READDIR && call->op != UK_HOST_FILE_OP_TRUNCATE &&
         call->op != UK_HOST_FILE_OP_FALLOCATE))
        return -22;
    if ((call->args.file.uid || call->args.file.gid) &&
        call->op != UK_HOST_FILE_OP_CREATE && call->op != UK_HOST_FILE_OP_MKDIR &&
        call->op != UK_HOST_FILE_OP_CHOWN)
        return -22;
    if (call->args.file.mode && call->op != UK_HOST_FILE_OP_CREATE &&
        call->op != UK_HOST_FILE_OP_MKDIR && call->op != UK_HOST_FILE_OP_CHMOD &&
        call->op != UK_HOST_FILE_OP_ACCESS)
        return -22;
    switch (call->op) {
    case UK_HOST_FILE_OP_GETCWD:
        if (flags || path)
            return -22;
        *fn = ops->getcwd;
        break;
    case UK_HOST_FILE_OP_OPEN:
    case UK_HOST_FILE_OP_CREATE: {
        int create = call->op == UK_HOST_FILE_OP_CREATE;
        uint32_t access = flags & (UK_FILE_WRITE | UK_FILE_RDWR);
        if (t->target_kind == UK_HOST_FILE_TARGET_TOKEN || call->len)
            return -22;
        if (!!(flags & UK_FILE_CREATE) != create || access == (UK_FILE_WRITE | UK_FILE_RDWR) ||
            (create && ((flags & UK_FILE_DIRECTORY) || call->args.file.mode > 07777U ||
                        call->args.file.uid == UINT32_MAX || call->args.file.gid == UINT32_MAX)))
            return -22;
        if (flags & ~(UK_FILE_DIRECTORY | UK_FILE_NOFOLLOW | UK_FILE_NONBLOCK |
                      UK_FILE_APPEND | UK_FILE_SYNC | UK_FILE_DSYNC | UK_FILE_EXCL |
                      UK_FILE_CREATE | UK_FILE_WRITE | UK_FILE_RDWR | UK_FILE_TRUNCATE))
            return -95;
        /* Authorize the whole open before entering any policy callback.
         * The prerequisites are permissions, not additional operations. */
        if (!ops->open || (access && !ops->write) ||
            ((flags & UK_FILE_TRUNCATE) && (!access || !ops->truncate)))
            return -95;
        *fn = create ? ops->create : ops->open;
        break;
    }
    case UK_HOST_FILE_OP_SYMLINK:
        if (!path || call->len || (flags && flags != UK_FILE_TYPED_LINK &&
                                   flags != (UK_FILE_TYPED_LINK | UK_FILE_DIRECTORY)))
            return -22;
        *fn = ops->symlink;
        break;
    case UK_HOST_FILE_OP_MKDIR:
        if (!path || !t->path_len || call->len || flags || call->args.file.mode > 07777U ||
            call->args.file.uid == UINT32_MAX || call->args.file.gid == UINT32_MAX)
            return -22;
        *fn = ops->mkdir;
        break;
    case UK_HOST_FILE_OP_UNLINK:
        if (!path || !t->path_len || call->len || (flags & ~UK_FILE_DIRECTORY))
            return -22;
        *fn = ops->unlink;
        break;
    case UK_HOST_FILE_OP_RENAME:
        if (!path || !t->path_len || call->len ||
            t[1].target_kind != UK_HOST_FILE_TARGET_PATH || !t[1].path_len ||
            (flags && flags != UK_FILE_NOREPLACE && flags != UK_FILE_EXCHANGE))
            return -22;
        *fn = ops->rename;
        break;
    case UK_HOST_FILE_OP_CHDIR:
        if (flags || call->len || (path && !t->path_len))
            return -22;
        *fn = ops->chdir;
        break;
    case UK_HOST_FILE_OP_CLOSE:
        if (flags || path || call->len)
            return -22;
        *fn = ops->close;
        break;
    case UK_HOST_FILE_OP_READ:
        if (path || flags || !call->len)
            return -22;
        *fn = ops->read;
        break;
    case UK_HOST_FILE_OP_WRITE:
        if (path || !call->len || (call->args.file.input_len && call->args.file.input_len < call->len) ||
            (flags & ~(UK_FILE_APPEND | UK_FILE_UPDATE_POS |
                       UK_FILE_SYNC | UK_FILE_DSYNC | UK_FILE_LIMIT)) ||
            ((flags & UK_FILE_UPDATE_POS) && !(flags & UK_FILE_APPEND)))
            return -22;
        *fn = ops->write;
        break;
    case UK_HOST_FILE_OP_TRUNCATE:
        if (call->len || (flags & ~UK_FILE_LIMIT) || (path && !t->path_len))
            return -22;
        *fn = ops->truncate;
        break;
#ifdef __linux__
    case UK_HOST_FILE_OP_FALLOCATE:
        /* A custom provider has no allocation callback. Do not bypass
         * its policy or interpret its opaque context as a built-in one. */
        if (!uk_host_native_provider(table))
            return -95;
        if (t->target_kind != UK_HOST_FILE_TARGET_TOKEN || call->len ||
            !call->args.file.input_len || call->args.file.input_len > INT64_MAX - offset ||
            (flags && flags != UK_FILE_PUNCH_HOLE && flags != UK_FILE_LIMIT) ||
            (!(flags & UK_FILE_LIMIT) && call->args.file.limit))
            return -22;
        *fn = uk_host_file_fallocate;
        break;
#endif
    case UK_HOST_FILE_OP_FSYNC:
        if (path || call->len || (flags & ~UK_FILE_DSYNC))
            return -22;
        *fn = ops->fsync;
        break;
    case UK_HOST_FILE_OP_READDIR:
        if (path || flags || call->len < UK_FILE_DIR_MIN)
            return -22;
        *fn = ops->readdir;
        break;
    case UK_HOST_FILE_OP_STAT:
        if ((flags & ~UK_FILE_NOFOLLOW) || call->len != sizeof(struct uk_file_stat))
            return -22;
        *fn = ops->stat;
        break;
    case UK_HOST_FILE_OP_READLINK:
        if (!path || !t->path_len || flags || !call->len || call->len > UK_FILE_MAX_PATH)
            return -22;
        *fn = ops->readlink;
        break;
    case UK_HOST_FILE_OP_CHMOD:
    case UK_HOST_FILE_OP_CHOWN:
        if (call->len || (flags & ~UK_FILE_NOFOLLOW) || call->args.file.mode > 07777U)
            return -22;
        *fn = call->op == UK_HOST_FILE_OP_CHMOD ? ops->chmod : ops->chown;
        break;
    case UK_HOST_FILE_OP_ACCESS:
        if (call->len || (flags & ~(UK_FILE_NOFOLLOW | UK_FILE_EACCESS)) || call->args.file.mode > 7)
            return -22;
        *fn = ops->access;
        break;
    case UK_HOST_FILE_OP_LINK:
        if (!path || !t->path_len || call->len || flags ||
            t[1].target_kind != UK_HOST_FILE_TARGET_PATH || !t[1].path_len)
            return -22;
        *fn = ops->link;
        break;
    case UK_HOST_FILE_OP_STATFS:
        if (path || flags || call->len != sizeof(struct uk_file_statfs))
            return -22;
        *fn = ops->statfs;
        break;
    case UK_HOST_FILE_OP_UTIMENS:
        if ((flags & ~UK_FILE_NOFOLLOW) || call->len != sizeof(struct uk_file_utimens))
            return -22;
        *fn = ops->utimens;
        break;
    default:
        return -95;
    }
    return 0;
}

static int64_t vm_handle_host_file(uk_vm_t *vm, struct uk_yield_req *yield)
{
    struct uk_syscalls *s = vm->syscalls;
    if (!s || !s->table.file)
        return -95;
    uk_arena_t *arena = vm->arena;
    struct uk_host_file_req wire;
    uint64_t p = yield->basic.a0;
    uint64_t outer = (uint8_t *)yield - arena->base;
    if (yield->flags || yield->basic.a1 != sizeof(wire) || yield->basic.a2)
        return -22;
    if (!validate_rw_range(arena, p, sizeof(wire)) ||
        overlap(p, sizeof(wire), outer, sizeof(*yield)))
        return -14;
    memcpy(&wire, arena->base + p, sizeof(wire));
    if (wire.size != sizeof(wire))
        return -22;
    uk_syscall_req_t call = {
        .size = sizeof(call),
        .group = UK_SYSCALL_FILE, .request_id = wire.request_id, .len = wire.len
    };
    uk_syscall_fn fn;
    const struct uk_host_file_target empty = {0};
    char path[2][UK_FILE_MAX_PATH + 1];
    struct uk_file_utimens utimes_snap;
    if (wire.action == UK_FILE_IPC) {
#ifdef __linux__
        if (!uk_host_native_provider(&s->table))
            return -95;
        if (wire.op < UK_IPC_SOCKET || wire.op > UK_IPC_WRITER ||
            wire.len > UK_IPC_MAX_IO + sizeof(struct uk_ipc_address))
            return -22;
        if (wire.target->target_kind) {
            int rc = file_target(vm, p, outer, wire.target, call.args.file.target, path[0], false);
            if (rc)
                return rc;
        }
        if (wire.len) {
            uint64_t data = wire.data_gpa;
            if (!data || !validate_rw_range(arena, data, wire.len) ||
                overlap(data, wire.len, p, sizeof(wire)) ||
                overlap(data, wire.len, outer, sizeof(*yield)))
                return -14;
            call.output = arena->base + data;
        }
        call.op = wire.op;
        call.args.file.mode = wire.mode;
        call.args.file.flags = wire.flags;
        call.args.file.uid = wire.uid;
        call.args.file.gid = wire.gid;
        return invoke(s, uk_host_file_ipc, &call, p, outer);
#else
        /* Let AF_UNIX keep the guest socket when host IPC is unavailable. */
        return -95;
#endif
    }
    if (wire.action == UK_FILE_SUBMIT) {
        int io = wire.op == UK_HOST_FILE_OP_READ || wire.op == UK_HOST_FILE_OP_WRITE ||
                 wire.op == UK_HOST_FILE_OP_READDIR;
        int utimens = wire.op == UK_HOST_FILE_OP_UTIMENS;
        if (!wire.request_id || wire.len > (io ? UK_FILE_MAX_IO : UK_FILE_MAX_INLINE))
            return -22;
        if (!wire.op || wire.op == UK_HOST_FILE_OP_RING || wire.op == UK_HOST_FILE_OP_CANCEL ||
            wire.op > UK_HOST_FILE_OP_FALLOCATE)
            return -95;
        bool pair = wire.op == UK_HOST_FILE_OP_RENAME || wire.op == UK_HOST_FILE_OP_SYMLINK ||
                    wire.op == UK_HOST_FILE_OP_LINK;
        if ((wire.data_gpa && !io && !utimens) ||
            (!pair && memcmp(&wire.target[1], &empty, sizeof(empty))))
            return -22;
        if (utimens) {
            if (!wire.data_gpa || wire.len != sizeof(utimes_snap) ||
                !validate_rw_range(arena, wire.data_gpa, sizeof(utimes_snap)) ||
                overlap(wire.data_gpa, sizeof(utimes_snap), p, sizeof(wire)) ||
                overlap(wire.data_gpa, sizeof(utimes_snap), outer, sizeof(*yield)))
                return -14;
            memcpy(&utimes_snap, arena->base + wire.data_gpa, sizeof(utimes_snap));
            call.input = &utimes_snap;
        }
        call.op = wire.op;
        call.args.file.offset = wire.offset;
        call.args.file.flags = wire.flags;
        call.args.file.mode = wire.mode;
        call.args.file.uid = wire.uid;
        call.args.file.gid = wire.gid;
        call.args.file.limit = wire.limit;
        call.args.file.input_len = wire.input_len;
        unsigned count = pair ? 2 : 1;
        for (unsigned i = 0; i < count; ++i) {
            int rc = file_target(vm, p, outer, &wire.target[i], &call.args.file.target[i], path[i],
                                 i == 1 && wire.op == UK_HOST_FILE_OP_SYMLINK);
            if (rc)
                return rc;
        }
        if (count == 2 && overlap(wire.target[0].path_gpa, wire.target[0].path_len,
                                  wire.target[1].path_gpa, wire.target[1].path_len))
            return -14;
        int rc = file_slot(&s->table, &call, &fn);
        if (rc)
            return rc;
        if (io) {
            uint64_t data = wire.data_gpa;
            if (!validate_rw_range(arena, data, wire.len) ||
                overlap(data, wire.len, p, sizeof(wire)) ||
                overlap(data, wire.len, outer, sizeof(*yield)))
                return -14;
            /* Only the slice outlives this callback. Its release needs
             * neither the VM nor its notification cookie after detach. */
            void *handle;
            void *buf = uk_arena_retain_rw_slice(vm, data, wire.len, &handle);
            if (!buf)
                return -12;
            call.file_buffer = (struct uk_file_buffer){handle, uk_arena_release_handle};
            if (wire.op == UK_HOST_FILE_OP_WRITE)
                call.input = buf;
            else
                call.output = buf;
            int64_t result = invoke(s, fn, &call, p, outer);
            if (result)
                uk_arena_release_handle(handle);
            return result > 0 ? -5 : result;
        }
    } else {
        if (wire.op || wire.offset || wire.flags || wire.mode || wire.uid || wire.gid ||
            memcmp(&wire.target[0], &empty, sizeof(empty)) ||
            memcmp(&wire.target[1], &empty, sizeof(empty)))
            return -22;
        if (wire.action == UK_FILE_RING) {
            uint64_t data = wire.data_gpa, len = wire.len;
            if (wire.request_id || (len && (len != sizeof(struct uk_file_ring) || (data & 7))))
                return -22;
            if ((!len && data) || (len && (!validate_rw_range(arena, data, len) ||
                overlap(data, len, p, sizeof(wire)) || overlap(data, len, outer, sizeof(*yield)))))
                return -14;
            call.output = len ? arena->base + data : NULL;
            call.op = UK_HOST_FILE_OP_RING;
            fn = s->file.ring;
        } else if (wire.action == UK_FILE_CANCEL) {
            if (!wire.request_id || wire.data_gpa || wire.len)
                return -22;
            call.op = UK_HOST_FILE_OP_CANCEL;
            fn = s->file.cancel;
        } else {
            return -95;
        }
    }
    int64_t rc = invoke(s, fn, &call, p, outer);
    return rc > 0 ? -5 : rc;
}

void vm_handle_syscall(uk_vm_t *vm, uk_vcpu_t *cpu, struct uk_yield_req *req)
{
    int64_t rc = req->kind == UK_YIELD_HOST_SOCKET ? dispatch_socket(vm, req) :
                 vm_handle_host_file(vm, req);
    req->basic.ret = cpu->ctx.yield_ret = rc;
}
