/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Pure C Node-API addon hosting libunkernel:
 *   - Refcounted External ArrayBuffer backed by uk_arena_retain/release
 *   - Range-checked External ArrayBuffer slices via uk_arena_retain_rw_slice
 *   - napi_detach_arraybuffer() on VM destroy for all external views
 *   - host_ops.notify -> uv_async_send() (libuv strictly confined to this layer)
 *   - Re-entrancy and deferred destroy safety around uk_resume()
 */

#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define PSAPI_VERSION 2
#include <windows.h>
#include <psapi.h>
typedef volatile LONG node_atomic_i32_t;
typedef SRWLOCK       node_rwlock_t;
static inline void    node_rwlock_init(node_rwlock_t *l)     { InitializeSRWLock(l); }
static inline void    node_rwlock_destroy(node_rwlock_t *l)  { (void)l; }
static inline void    node_rwlock_rdlock(node_rwlock_t *l)   { AcquireSRWLockShared(l); }
static inline void    node_rwlock_rdunlock(node_rwlock_t *l) { ReleaseSRWLockShared(l); }
static inline void    node_rwlock_wrlock(node_rwlock_t *l)   { AcquireSRWLockExclusive(l); }
static inline void    node_rwlock_wrunlock(node_rwlock_t *l) { ReleaseSRWLockExclusive(l); }
static inline int32_t node_a_inc(node_atomic_i32_t *p)       { return (int32_t)InterlockedIncrement(p); }
static inline int32_t node_a_dec(node_atomic_i32_t *p)       { return (int32_t)InterlockedDecrement(p); }
static inline int32_t node_a_load(node_atomic_i32_t *p)      { return (int32_t)InterlockedCompareExchange(p, 0, 0); }
#else
#ifdef __APPLE__
#include <mach/mach.h>
#endif
#include <pthread.h>
#include <stdio.h>
typedef int32_t          node_atomic_i32_t;
typedef pthread_rwlock_t node_rwlock_t;
static inline void    node_rwlock_init(node_rwlock_t *l)     { pthread_rwlock_init(l, NULL); }
static inline void    node_rwlock_destroy(node_rwlock_t *l)  { pthread_rwlock_destroy(l); }
static inline void    node_rwlock_rdlock(node_rwlock_t *l)   { pthread_rwlock_rdlock(l); }
static inline void    node_rwlock_rdunlock(node_rwlock_t *l) { pthread_rwlock_unlock(l); }
static inline void    node_rwlock_wrlock(node_rwlock_t *l)   { pthread_rwlock_wrlock(l); }
static inline void    node_rwlock_wrunlock(node_rwlock_t *l) { pthread_rwlock_unlock(l); }
static inline int32_t node_a_inc(node_atomic_i32_t *p)       { return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST); }
static inline int32_t node_a_dec(node_atomic_i32_t *p)       { return __atomic_sub_fetch(p, 1, __ATOMIC_SEQ_CST); }
static inline int32_t node_a_load(node_atomic_i32_t *p)      { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }
#endif

#include <node_api.h>
#include <uv.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "unkernel.h"

/* Global diagnostic counters for leak verification */
static node_atomic_i32_t g_live_vms  = 0;
static node_atomic_i32_t g_live_bufs = 0;

struct node_vm;

typedef struct tracked_buf {
    struct node_vm     *owner;        /* NULL once detached/unlinked by VM destroy */
    napi_ref            weak_ref;     /* refcount == 0 weak ref to External ArrayBuffer */
    uint8_t            *base;         /* arena_base for main arena */
    void               *slice_handle; /* non-NULL for rw_slice */
    int                 is_slice;
    struct tracked_buf *prev;
    struct tracked_buf *next;
} tracked_buf_t;

typedef struct node_vm {
    napi_env         env;
    napi_env         call_env;        /* Active env during uk_resume() */
    uk_vm_t         *vm;
    uint64_t         arena_size;
    uint64_t         rw_start;

    /* Reusable 88-byte uk_device_req_t scratch ArrayBuffer */
    napi_ref         req_buf_ref;
    uint8_t         *req_scratch;

    /* JS callback references */
    napi_ref         notify_ref;
    napi_ref         con_write_ref;
    napi_ref         con_read_ref;
    napi_ref         con_size_ref;
    napi_ref         panic_write_ref;
    napi_ref         device_call_ref;
    napi_ref         clock_mono_ref;
    napi_ref         clock_real_ref;
    napi_ref         random_get_ref;

    /* Pending JS exception captured inside a sync callback */
    napi_ref         pending_exc_ref;

    /* Cross-thread wakeup handle (libuv confined here) */
    node_rwlock_t    async_lock;
    uv_async_t      *async_handle;
    int              async_closing;

    /* Tracked External ArrayBuffers for detach on destroy */
    tracked_buf_t   *bufs_head;

    /* Lifecycle state */
    int              in_resume;
    int              destroy_deferred;
    int              destroyed;
} node_vm_t;

static void throw_err(napi_env env, const char *msg)
{
    napi_throw_error(env, NULL, msg);
}

static void on_uv_close_free(uv_handle_t *h)
{
    free(h);
}

static void tracked_buf_link(node_vm_t *nvm, tracked_buf_t *b)
{
    b->owner = nvm;
    b->prev = NULL;
    b->next = nvm->bufs_head;
    if (nvm->bufs_head)
        nvm->bufs_head->prev = b;
    nvm->bufs_head = b;
}

static void tracked_buf_unlink(tracked_buf_t *b)
{
    node_vm_t *nvm = b->owner;
    if (!nvm)
        return;
    if (b->prev)
        b->prev->next = b->next;
    else
        nvm->bufs_head = b->next;
    if (b->next)
        b->next->prev = b->prev;
    b->owner = NULL;
    b->prev = NULL;
    b->next = NULL;
}

static void tracked_buf_finalize(napi_env env, void *finalize_data, void *finalize_hint)
{
    (void)finalize_data;
    tracked_buf_t *b = (tracked_buf_t *)finalize_hint;
    if (!b)
        return;

    if (b->owner) {
        tracked_buf_unlink(b);
    }
    if (b->weak_ref) {
        napi_delete_reference(env, b->weak_ref);
        b->weak_ref = NULL;
    }

    if (b->is_slice) {
        uk_arena_release_handle(b->slice_handle);
        b->slice_handle = NULL;
    } else {
        uk_arena_release(b->base);
        b->base = NULL;
    }

    node_a_dec(&g_live_bufs);
    free(b);
}

static void detach_all_buffers(napi_env env, node_vm_t *nvm)
{
    while (nvm->bufs_head) {
        tracked_buf_t *b = nvm->bufs_head;
        tracked_buf_unlink(b);

        if (b->weak_ref) {
            napi_value ab = NULL;
            if (napi_get_reference_value(env, b->weak_ref, &ab) == napi_ok && ab != NULL) {
                /* Best-effort detach; already-detached buffers simply return an error we ignore */
                napi_detach_arraybuffer(env, ab);
            }
            napi_delete_reference(env, b->weak_ref);
            b->weak_ref = NULL;
        }
        /* Do NOT free b here; tracked_buf_finalize will release the arena and free b on GC */
    }
}

static void delete_ref_if_set(napi_env env, napi_ref *r)
{
    if (*r) {
        napi_delete_reference(env, *r);
        *r = NULL;
    }
}

static void close_async_handle(node_vm_t *nvm)
{
    uv_async_t *h = NULL;
    node_rwlock_wrlock(&nvm->async_lock);
    nvm->async_closing = 1;
    h = nvm->async_handle;
    nvm->async_handle = NULL;
    node_rwlock_wrunlock(&nvm->async_lock);

    if (h) {
        h->data = NULL;
        uv_close((uv_handle_t *)h, on_uv_close_free);
    }
}

static void node_vm_cleanup(napi_env env, node_vm_t *nvm)
{
    if (nvm->destroyed)
        return;
    nvm->destroyed = 1;

    close_async_handle(nvm);

    if (nvm->vm) {
        uk_vm_t *vm = nvm->vm;
        nvm->vm = NULL;
        uk_destroy(vm);
        node_a_dec(&g_live_vms);
    }

    detach_all_buffers(env, nvm);

    delete_ref_if_set(env, &nvm->req_buf_ref);
    nvm->req_scratch = NULL;
    delete_ref_if_set(env, &nvm->notify_ref);
    delete_ref_if_set(env, &nvm->con_write_ref);
    delete_ref_if_set(env, &nvm->con_read_ref);
    delete_ref_if_set(env, &nvm->con_size_ref);
    delete_ref_if_set(env, &nvm->panic_write_ref);
    delete_ref_if_set(env, &nvm->device_call_ref);
    delete_ref_if_set(env, &nvm->clock_mono_ref);
    delete_ref_if_set(env, &nvm->clock_real_ref);
    delete_ref_if_set(env, &nvm->random_get_ref);
    delete_ref_if_set(env, &nvm->pending_exc_ref);
}

static void node_vm_free(node_vm_t *nvm)
{
    if (!nvm)
        return;
    node_rwlock_destroy(&nvm->async_lock);
    free(nvm);
}

static void node_vm_external_finalize(napi_env env, void *data, void *hint)
{
    (void)hint;
    node_vm_t *nvm = (node_vm_t *)data;
    if (!nvm)
        return;
    node_vm_cleanup(env, nvm);
    node_vm_free(nvm);
}

/* Capture any JS exception thrown inside a sync callback and ask the VM to stop */
static void capture_callback_exception(node_vm_t *nvm, napi_env env)
{
    bool pending = false;
    if (napi_is_exception_pending(env, &pending) == napi_ok && pending) {
        napi_value exc = NULL;
        if (napi_get_and_clear_last_exception(env, &exc) == napi_ok && exc != NULL) {
            if (!nvm->pending_exc_ref) {
                napi_create_reference(env, exc, 1, &nvm->pending_exc_ref);
            }
        }
        if (nvm->vm)
            uk_request_stop(nvm->vm);
    }
}

/* libuv async callback on the Node.js event loop thread */
static void on_uv_async(uv_async_t *handle)
{
    node_vm_t *nvm = (node_vm_t *)handle->data;
    if (!nvm || nvm->destroyed || !nvm->notify_ref)
        return;

    napi_env env = nvm->env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok)
        return;

    napi_value cb = NULL;
    if (napi_get_reference_value(env, nvm->notify_ref, &cb) == napi_ok && cb != NULL) {
        napi_value global = NULL;
        napi_get_global(env, &global);
        napi_value ignored = NULL;
        napi_status st = napi_make_callback(env, NULL, global, cb, 0, NULL, &ignored);
        if (st == napi_pending_exception) {
            napi_value exc = NULL;
            if (napi_get_and_clear_last_exception(env, &exc) == napi_ok && exc != NULL) {
                napi_fatal_exception(env, exc);
            }
        }
    }

    napi_close_handle_scope(env, scope);
}

/* ---- uk_host_ops_t callbacks ---- */

static void host_notify(void *ud)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm)
        return;
    node_rwlock_rdlock(&nvm->async_lock);
    if (!nvm->async_closing && nvm->async_handle) {
        uv_async_send(nvm->async_handle);
    }
    node_rwlock_rdunlock(&nvm->async_lock);
}

static uint64_t host_clock_mono(void *ud)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm || !nvm->call_env || !nvm->clock_mono_ref || nvm->pending_exc_ref)
        return 0;
    napi_env env = nvm->call_env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok)
        return 0;

    uint64_t out = 0;
    napi_value cb = NULL, global = NULL, ret = NULL;
    if (napi_get_reference_value(env, nvm->clock_mono_ref, &cb) == napi_ok && cb) {
        napi_get_global(env, &global);
        if (napi_call_function(env, global, cb, 0, NULL, &ret) == napi_ok && ret) {
            napi_valuetype vt = napi_undefined;
            napi_typeof(env, ret, &vt);
            if (vt == napi_bigint) {
                bool lossless = false;
                napi_get_value_bigint_uint64(env, ret, &out, &lossless);
            } else if (vt == napi_number) {
                double d = 0.0;
                napi_get_value_double(env, ret, &d);
                if (d > 0.0)
                    out = (uint64_t)d;
            }
        } else {
            capture_callback_exception(nvm, env);
        }
    }
    napi_close_handle_scope(env, scope);
    return out;
}

static uint64_t host_clock_real(void *ud)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm || !nvm->call_env || !nvm->clock_real_ref || nvm->pending_exc_ref)
        return 0;
    napi_env env = nvm->call_env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok)
        return 0;

    uint64_t out = 0;
    napi_value cb = NULL, global = NULL, ret = NULL;
    if (napi_get_reference_value(env, nvm->clock_real_ref, &cb) == napi_ok && cb) {
        napi_get_global(env, &global);
        if (napi_call_function(env, global, cb, 0, NULL, &ret) == napi_ok && ret) {
            napi_valuetype vt = napi_undefined;
            napi_typeof(env, ret, &vt);
            if (vt == napi_bigint) {
                bool lossless = false;
                napi_get_value_bigint_uint64(env, ret, &out, &lossless);
            } else if (vt == napi_number) {
                double d = 0.0;
                napi_get_value_double(env, ret, &d);
                if (d > 0.0)
                    out = (uint64_t)d;
            }
        } else {
            capture_callback_exception(nvm, env);
        }
    }
    napi_close_handle_scope(env, scope);
    return out;
}

static int32_t host_random_get(void *ud, uint64_t dst_gpa, uint64_t len)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm || !nvm->call_env || !nvm->random_get_ref || nvm->pending_exc_ref)
        return -5;
    napi_env env = nvm->call_env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok)
        return -5;

    int32_t out = 0;
    napi_value cb = NULL, global = NULL, ret = NULL;
    napi_value args[2];
    if (napi_get_reference_value(env, nvm->random_get_ref, &cb) == napi_ok && cb) {
        napi_get_global(env, &global);
        napi_create_double(env, (double)dst_gpa, &args[0]);
        napi_create_double(env, (double)len, &args[1]);
        if (napi_call_function(env, global, cb, 2, args, &ret) == napi_ok && ret) {
            napi_valuetype vt = napi_undefined;
            napi_typeof(env, ret, &vt);
            if (vt == napi_number)
                napi_get_value_int32(env, ret, &out);
        } else {
            capture_callback_exception(nvm, env);
            out = -5;
        }
    }
    napi_close_handle_scope(env, scope);
    return out;
}

static int64_t host_console_write(void *ud, uint64_t src_gpa, uint64_t len)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm || !nvm->call_env || !nvm->con_write_ref || nvm->pending_exc_ref)
        return (int64_t)len;
    napi_env env = nvm->call_env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok)
        return (int64_t)len;

    int64_t out = (int64_t)len;
    napi_value cb = NULL, global = NULL, ret = NULL;
    napi_value args[2];
    if (napi_get_reference_value(env, nvm->con_write_ref, &cb) == napi_ok && cb) {
        napi_get_global(env, &global);
        napi_create_double(env, (double)src_gpa, &args[0]);
        napi_create_double(env, (double)len, &args[1]);
        if (napi_call_function(env, global, cb, 2, args, &ret) == napi_ok && ret) {
            napi_valuetype vt = napi_undefined;
            napi_typeof(env, ret, &vt);
            if (vt == napi_number)
                napi_get_value_int64(env, ret, &out);
        } else {
            capture_callback_exception(nvm, env);
        }
    }
    napi_close_handle_scope(env, scope);
    return out;
}

static int64_t host_console_read(void *ud, uint64_t dst_gpa, uint64_t len)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm || !nvm->call_env || !nvm->con_read_ref || nvm->pending_exc_ref)
        return 0;
    napi_env env = nvm->call_env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok)
        return 0;

    int64_t out = 0;
    napi_value cb = NULL, global = NULL, ret = NULL;
    napi_value args[2];
    if (napi_get_reference_value(env, nvm->con_read_ref, &cb) == napi_ok && cb) {
        napi_get_global(env, &global);
        napi_create_double(env, (double)dst_gpa, &args[0]);
        napi_create_double(env, (double)len, &args[1]);
        if (napi_call_function(env, global, cb, 2, args, &ret) == napi_ok && ret) {
            napi_valuetype vt = napi_undefined;
            napi_typeof(env, ret, &vt);
            if (vt == napi_number)
                napi_get_value_int64(env, ret, &out);
        } else {
            capture_callback_exception(nvm, env);
        }
    }
    napi_close_handle_scope(env, scope);
    return out;
}

static uint32_t host_console_size(void *ud)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm || !nvm->call_env || !nvm->con_size_ref || nvm->pending_exc_ref)
        return 0;
    napi_env env = nvm->call_env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok)
        return 0;

    uint32_t out = 0;
    napi_value cb = NULL, global = NULL, ret = NULL;
    if (napi_get_reference_value(env, nvm->con_size_ref, &cb) == napi_ok && cb) {
        napi_get_global(env, &global);
        if (napi_call_function(env, global, cb, 0, NULL, &ret) == napi_ok && ret) {
            napi_valuetype vt = napi_undefined;
            napi_typeof(env, ret, &vt);
            if (vt == napi_number)
                napi_get_value_uint32(env, ret, &out);
        } else {
            capture_callback_exception(nvm, env);
        }
    }
    napi_close_handle_scope(env, scope);
    return out;
}

static void host_panic_write(void *ud, uint64_t src_gpa, uint64_t len)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm || !nvm->call_env || !nvm->panic_write_ref || nvm->pending_exc_ref)
        return;
    napi_env env = nvm->call_env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok)
        return;

    napi_value cb = NULL, global = NULL, ret = NULL;
    napi_value args[2];
    if (napi_get_reference_value(env, nvm->panic_write_ref, &cb) == napi_ok && cb) {
        napi_get_global(env, &global);
        napi_create_double(env, (double)src_gpa, &args[0]);
        napi_create_double(env, (double)len, &args[1]);
        if (napi_call_function(env, global, cb, 2, args, &ret) != napi_ok) {
            capture_callback_exception(nvm, env);
        }
    }
    napi_close_handle_scope(env, scope);
}

static int32_t host_device_call(void *ud, uk_device_req_t *req)
{
    node_vm_t *nvm = (node_vm_t *)ud;
    if (!nvm || !nvm->call_env || !nvm->device_call_ref || !nvm->req_scratch || nvm->pending_exc_ref) {
        req->result = -19; /* -ENODEV */
        return 0;
    }
    napi_env env = nvm->call_env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok) {
        req->result = -19;
        return 0;
    }

    memcpy(nvm->req_scratch, req, sizeof(*req));

    napi_value cb = NULL, global = NULL, ret = NULL;
    napi_value args[3];
    if (napi_get_reference_value(env, nvm->device_call_ref, &cb) == napi_ok && cb) {
        napi_get_global(env, &global);
        napi_create_uint32(env, req->device_id, &args[0]);
        napi_create_uint32(env, req->op_id, &args[1]);
        napi_create_uint32(env, req->argc, &args[2]);
        if (napi_call_function(env, global, cb, 3, args, &ret) == napi_ok && ret) {
            napi_valuetype vt = napi_undefined;
            napi_typeof(env, ret, &vt);
            if (vt == napi_bigint) {
                int64_t val = 0;
                bool lossless = false;
                napi_get_value_bigint_int64(env, ret, &val, &lossless);
                req->result = val;
            } else if (vt == napi_number) {
                int64_t val = 0;
                napi_get_value_int64(env, ret, &val);
                req->result = val;
            } else if (vt == napi_boolean) {
                bool b = false;
                napi_get_value_bool(env, ret, &b);
                req->result = b ? 1 : 0;
            } else {
                /* Also allow JS to have written directly into reqScratch.result */
                uk_device_req_t *scratch = (uk_device_req_t *)nvm->req_scratch;
                req->result = scratch->result;
            }
        } else {
            capture_callback_exception(nvm, env);
            req->result = -5; /* -EIO */
        }
    } else {
        req->result = -19;
    }

    napi_close_handle_scope(env, scope);
    return 0;
}

/* ---- Helpers for reading options object ---- */

static int get_opt_string(napi_env env, napi_value obj, const char *key, char **out)
{
    *out = NULL;
    bool has = false;
    if (napi_has_named_property(env, obj, key, &has) != napi_ok || !has)
        return 0;
    napi_value v = NULL;
    if (napi_get_named_property(env, obj, key, &v) != napi_ok)
        return -1;
    napi_valuetype vt = napi_undefined;
    napi_typeof(env, v, &vt);
    if (vt == napi_undefined || vt == napi_null)
        return 0;
    if (vt != napi_string)
        return -1;
    size_t len = 0;
    if (napi_get_value_string_utf8(env, v, NULL, 0, &len) != napi_ok)
        return -1;
    char *buf = (char *)malloc(len + 1);
    if (!buf)
        return -1;
    size_t got = 0;
    if (napi_get_value_string_utf8(env, v, buf, len + 1, &got) != napi_ok) {
        free(buf);
        return -1;
    }
    buf[got] = '\0';
    *out = buf;
    return 0;
}

static int get_opt_fn_ref(napi_env env, napi_value obj, const char *key, napi_ref *out_ref)
{
    *out_ref = NULL;
    bool has = false;
    if (napi_has_named_property(env, obj, key, &has) != napi_ok || !has)
        return 0;
    napi_value v = NULL;
    if (napi_get_named_property(env, obj, key, &v) != napi_ok)
        return -1;
    napi_valuetype vt = napi_undefined;
    napi_typeof(env, v, &vt);
    if (vt == napi_undefined || vt == napi_null)
        return 0;
    if (vt != napi_function)
        return -1;
    return (napi_create_reference(env, v, 1, out_ref) == napi_ok) ? 0 : -1;
}

static int get_opt_u64(napi_env env, napi_value obj, const char *key, uint64_t def, uint64_t *out)
{
    *out = def;
    bool has = false;
    if (napi_has_named_property(env, obj, key, &has) != napi_ok || !has)
        return 0;
    napi_value v = NULL;
    if (napi_get_named_property(env, obj, key, &v) != napi_ok)
        return -1;
    napi_valuetype vt = napi_undefined;
    napi_typeof(env, v, &vt);
    if (vt == napi_undefined || vt == napi_null)
        return 0;
    if (vt == napi_bigint) {
        bool lossless = false;
        return (napi_get_value_bigint_uint64(env, v, out, &lossless) == napi_ok) ? 0 : -1;
    }
    if (vt == napi_number) {
        double d = 0.0;
        if (napi_get_value_double(env, v, &d) != napi_ok || d < 0.0)
            return -1;
        *out = (uint64_t)d;
        return 0;
    }
    return -1;
}

static int get_opt_bool(napi_env env, napi_value obj, const char *key, int def, int *out)
{
    *out = def;
    bool has = false;
    if (napi_has_named_property(env, obj, key, &has) != napi_ok || !has)
        return 0;
    napi_value v = NULL;
    if (napi_get_named_property(env, obj, key, &v) != napi_ok)
        return -1;
    napi_valuetype vt = napi_undefined;
    napi_typeof(env, v, &vt);
    if (vt == napi_undefined || vt == napi_null)
        return 0;
    bool b = false;
    if (napi_get_value_bool(env, v, &b) != napi_ok)
        return -1;
    *out = b ? 1 : 0;
    return 0;
}

static node_vm_t *unwrap_vm(napi_env env, napi_value arg)
{
    napi_valuetype vt = napi_undefined;
    if (napi_typeof(env, arg, &vt) != napi_ok)
        return NULL;
    napi_value ext = arg;
    if (vt == napi_object) {
        if (napi_get_named_property(env, arg, "_handle", &ext) != napi_ok)
            return NULL;
    }
    void *ptr = NULL;
    if (napi_get_value_external(env, ext, &ptr) != napi_ok)
        return NULL;
    return (node_vm_t *)ptr;
}

/* ---- Exported N-API methods ---- */

static napi_value fn_create(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_err(env, "create(options) requires an options object");
        return NULL;
    }

    napi_value opts = argv[0];
    char *kernel_path = NULL;
    char *initrd_path = NULL;
    char *cmdline = NULL;
    uint64_t memory_bytes = 512ULL * 1024ULL * 1024ULL;
    uint64_t nr_cpus = 1;
    int force_high = 0;

    if (get_opt_string(env, opts, "kernelPath", &kernel_path) != 0 || !kernel_path || !kernel_path[0]) {
        free(kernel_path);
        throw_err(env, "create: options.kernelPath must be a non-empty string");
        return NULL;
    }
    if (get_opt_string(env, opts, "initrdPath", &initrd_path) != 0 ||
        get_opt_string(env, opts, "cmdline", &cmdline) != 0 ||
        get_opt_u64(env, opts, "memoryBytes", memory_bytes, &memory_bytes) != 0 ||
        get_opt_u64(env, opts, "nrCpus", 1, &nr_cpus) != 0 ||
        get_opt_bool(env, opts, "forceHighArena", 0, &force_high) != 0) {
        free(kernel_path);
        free(initrd_path);
        free(cmdline);
        throw_err(env, "create: invalid options");
        return NULL;
    }

    /* Optional in-memory initrdBytes (Uint8Array / Buffer) */
    const uint8_t *initrd_bytes = NULL;
    uint64_t initrd_len = 0;
    {
        bool has = false;
        if (napi_has_named_property(env, opts, "initrdBytes", &has) == napi_ok && has) {
            napi_value v = NULL;
            napi_get_named_property(env, opts, "initrdBytes", &v);
            napi_valuetype vt = napi_undefined;
            napi_typeof(env, v, &vt);
            if (vt != napi_undefined && vt != napi_null) {
                bool is_ta = false;
                napi_is_typedarray(env, v, &is_ta);
                if (!is_ta) {
                    free(kernel_path); free(initrd_path); free(cmdline);
                    throw_err(env, "create: options.initrdBytes must be a Uint8Array");
                    return NULL;
                }
                napi_typedarray_type tat;
                size_t byte_len = 0, byte_off = 0;
                void *data_ptr = NULL;
                napi_value ab = NULL;
                if (napi_get_typedarray_info(env, v, &tat, &byte_len, &data_ptr, &ab, &byte_off) != napi_ok ||
                    tat != napi_uint8_array) {
                    free(kernel_path); free(initrd_path); free(cmdline);
                    throw_err(env, "create: options.initrdBytes must be a Uint8Array");
                    return NULL;
                }
                initrd_bytes = (const uint8_t *)data_ptr;
                initrd_len = (uint64_t)byte_len;
            }
        }
    }

    node_vm_t *nvm = (node_vm_t *)calloc(1, sizeof(*nvm));
    if (!nvm) {
        free(kernel_path); free(initrd_path); free(cmdline);
        throw_err(env, "create: out of memory");
        return NULL;
    }
    nvm->env = env;
    node_rwlock_init(&nvm->async_lock);

    if (get_opt_fn_ref(env, opts, "onNotify", &nvm->notify_ref) != 0 ||
        get_opt_fn_ref(env, opts, "onConsoleWrite", &nvm->con_write_ref) != 0 ||
        get_opt_fn_ref(env, opts, "onConsoleRead", &nvm->con_read_ref) != 0 ||
        get_opt_fn_ref(env, opts, "onConsoleSize", &nvm->con_size_ref) != 0 ||
        get_opt_fn_ref(env, opts, "onPanicWrite", &nvm->panic_write_ref) != 0 ||
        get_opt_fn_ref(env, opts, "onDeviceCall", &nvm->device_call_ref) != 0 ||
        get_opt_fn_ref(env, opts, "onClockMonotonic", &nvm->clock_mono_ref) != 0 ||
        get_opt_fn_ref(env, opts, "onClockRealtime", &nvm->clock_real_ref) != 0 ||
        get_opt_fn_ref(env, opts, "onRandomGet", &nvm->random_get_ref) != 0) {
        free(kernel_path); free(initrd_path); free(cmdline);
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "create: callback option must be a function");
        return NULL;
    }

    /* Create reusable 88-byte device request scratch buffer */
    napi_value req_ab = NULL;
    void *req_data = NULL;
    if (napi_create_arraybuffer(env, sizeof(uk_device_req_t), &req_data, &req_ab) != napi_ok ||
        napi_create_reference(env, req_ab, 1, &nvm->req_buf_ref) != napi_ok) {
        free(kernel_path); free(initrd_path); free(cmdline);
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "create: failed to allocate reqBuffer");
        return NULL;
    }
    memset(req_data, 0, sizeof(uk_device_req_t));
    nvm->req_scratch = (uint8_t *)req_data;

    /* Initialize libuv async wakeup handle (unreffed by default) */
    uv_loop_t *loop = NULL;
    if (napi_get_uv_event_loop(env, &loop) != napi_ok || !loop) {
        free(kernel_path); free(initrd_path); free(cmdline);
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "create: napi_get_uv_event_loop failed");
        return NULL;
    }
    uv_async_t *ah = (uv_async_t *)calloc(1, sizeof(*ah));
    if (!ah || uv_async_init(loop, ah, on_uv_async) != 0) {
        free(ah);
        free(kernel_path); free(initrd_path); free(cmdline);
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "create: uv_async_init failed");
        return NULL;
    }
    ah->data = nvm;
    uv_unref((uv_handle_t *)ah);
    nvm->async_handle = ah;

    /* Prepare uk_host_ops_t (keep clock/random NULL unless overridden for native fast-path) */
    uk_host_ops_t hops;
    memset(&hops, 0, sizeof(hops));
    hops.user_data       = nvm;
    hops.notify          = host_notify;
    hops.clock_monotonic = nvm->clock_mono_ref ? host_clock_mono : NULL;
    hops.clock_realtime  = nvm->clock_real_ref ? host_clock_real : NULL;
    hops.random_get      = nvm->random_get_ref ? host_random_get : NULL;
    hops.console_write   = nvm->con_write_ref ? host_console_write : NULL;
    hops.console_read    = nvm->con_read_ref ? host_console_read : NULL;
    hops.console_size    = nvm->con_size_ref ? host_console_size : NULL;
    hops.panic_write     = nvm->panic_write_ref ? host_panic_write : NULL;
    hops.device_call     = nvm->device_call_ref ? host_device_call : NULL;

    uk_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.abi_version  = UK_PUBLIC_ABI_VERSION;
    cfg.nr_cpus      = (uint32_t)nr_cpus;
    cfg.memory_bytes = memory_bytes;
    cfg.kernel_path  = kernel_path;
    cfg.initrd_path  = initrd_path;
    cfg.initrd_bytes = initrd_bytes;
    cfg.initrd_len   = initrd_len;
    cfg.cmdline      = cmdline;
    cfg.ops          = &hops;
    cfg.flags        = force_high ? UK_CFG_FLAG_FORCE_HIGH_ARENA : 0U;

    char err_buf[512];
    err_buf[0] = '\0';
    uk_vm_t *vm = uk_create(&cfg, err_buf, sizeof(err_buf));

    free(kernel_path);
    free(initrd_path);
    free(cmdline);

    if (!vm) {
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, err_buf[0] ? err_buf : "uk_create failed");
        return NULL;
    }

    nvm->vm = vm;
    node_a_inc(&g_live_vms);

    /* Retain main Arena for internal External ArrayBuffer */
    uint64_t sz = 0, rw = 0;
    uint8_t *base = uk_arena_retain(vm, &sz, &rw);
    if (!base) {
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "uk_arena_retain failed");
        return NULL;
    }
    nvm->arena_size = sz;
    nvm->rw_start = rw;

    tracked_buf_t *tb = (tracked_buf_t *)calloc(1, sizeof(*tb));
    if (!tb) {
        uk_arena_release(base);
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "out of memory allocating tracked_buf_t");
        return NULL;
    }
    tb->base = base;
    tb->is_slice = 0;
    node_a_inc(&g_live_bufs);

    napi_value mem_ab = NULL;
    if (napi_create_external_arraybuffer(env, base, (size_t)sz, tracked_buf_finalize, tb, &mem_ab) != napi_ok) {
        node_a_dec(&g_live_bufs);
        free(tb);
        uk_arena_release(base);
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "napi_create_external_arraybuffer failed");
        return NULL;
    }
    if (napi_create_reference(env, mem_ab, 0, &tb->weak_ref) != napi_ok) {
        /* mem_ab exists and will run tracked_buf_finalize; still fail create cleanly */
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "napi_create_reference failed");
        return NULL;
    }
    tracked_buf_link(nvm, tb);

    /* Wrap nvm in an external handle inside a plain JS object */
    napi_value ext = NULL, out_obj = NULL, v_size = NULL, v_rw = NULL;
    if (napi_create_external(env, nvm, node_vm_external_finalize, NULL, &ext) != napi_ok) {
        node_vm_cleanup(env, nvm);
        node_vm_free(nvm);
        throw_err(env, "napi_create_external failed");
        return NULL;
    }

    napi_create_object(env, &out_obj);
    napi_create_double(env, (double)sz, &v_size);
    napi_create_double(env, (double)rw, &v_rw);

    napi_set_named_property(env, out_obj, "_handle", ext);
    napi_set_named_property(env, out_obj, "memory", mem_ab);
    napi_set_named_property(env, out_obj, "memorySize", v_size);
    napi_set_named_property(env, out_obj, "rwStart", v_rw);
    napi_set_named_property(env, out_obj, "reqBuffer", req_ab);
    return out_obj;
}

static napi_value fn_resume(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_err(env, "resume(vm) requires a vm handle");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    if (!nvm) {
        throw_err(env, "resume: invalid vm handle");
        return NULL;
    }

    uk_exit_t res;
    if (!nvm->vm || nvm->destroyed) {
        res.kind = UK_EXIT_ERROR;
        res.exit_code = -1;
        res.timeout_ns = 0;
    } else {
        napi_env prev_env = nvm->call_env;
        nvm->call_env = env;
        nvm->in_resume++;
        res = uk_resume(nvm->vm);
        nvm->in_resume--;
        nvm->call_env = prev_env;
    }

    /* If a sync callback threw a JS exception, retrieve it before potential cleanup */
    napi_value pending_exc = NULL;
    if (nvm->in_resume == 0 && nvm->pending_exc_ref) {
        napi_get_reference_value(env, nvm->pending_exc_ref, &pending_exc);
        delete_ref_if_set(env, &nvm->pending_exc_ref);
    }

    /* If destroy() was invoked while inside a sync callback, complete teardown now */
    if (nvm->in_resume == 0 && nvm->destroy_deferred) {
        nvm->destroy_deferred = 0;
        /* libunkernel already finalized & freed uk_vm_t when uk_resume unwound */
        nvm->vm = NULL;
        node_vm_cleanup(env, nvm);
    }

    if (pending_exc) {
        napi_throw(env, pending_exc);
        return NULL;
    }

    napi_value out = NULL, v_kind = NULL, v_code = NULL, v_timeout = NULL;
    napi_create_object(env, &out);
    napi_create_uint32(env, res.kind, &v_kind);
    napi_create_int32(env, res.exit_code, &v_code);
    napi_create_double(env, (double)res.timeout_ns, &v_timeout);
    napi_set_named_property(env, out, "kind", v_kind);
    napi_set_named_property(env, out, "exitCode", v_code);
    napi_set_named_property(env, out, "timeoutNs", v_timeout);
    return out;
}

static napi_value fn_raise_irq_mask(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_err(env, "raiseIrqMask(vm, mask) requires 2 arguments");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    uint32_t mask = 0;
    if (!nvm || napi_get_value_uint32(env, argv[1], &mask) != napi_ok) {
        throw_err(env, "raiseIrqMask: invalid arguments");
        return NULL;
    }
    if (nvm->vm && !nvm->destroyed) {
        uk_raise_irq_mask(nvm->vm, mask);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_request_stop(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_err(env, "requestStop(vm) requires 1 argument");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    if (nvm && nvm->vm && !nvm->destroyed) {
        uk_request_stop(nvm->vm);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_destroy(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_err(env, "destroy(vm) requires 1 argument");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    if (nvm && !nvm->destroyed) {
        if (nvm->in_resume > 0) {
            /* Called inside a sync callback: defer cleanup until uk_resume() returns */
            if (nvm->vm && !nvm->destroy_deferred) {
                nvm->destroy_deferred = 1;
                uk_destroy(nvm->vm);
                node_a_dec(&g_live_vms);
            }
        } else {
            node_vm_cleanup(env, nvm);
        }
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_set_ref(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_err(env, "setRef(vm, ref) requires 2 arguments");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    bool ref = false;
    if (!nvm || napi_get_value_bool(env, argv[1], &ref) != napi_ok) {
        throw_err(env, "setRef: invalid arguments");
        return NULL;
    }
    node_rwlock_rdlock(&nvm->async_lock);
    if (!nvm->async_closing && nvm->async_handle) {
        if (ref)
            uv_ref((uv_handle_t *)nvm->async_handle);
        else
            uv_unref((uv_handle_t *)nvm->async_handle);
    }
    node_rwlock_rdunlock(&nvm->async_lock);

    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_get_irq_word_offset(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_err(env, "getIrqWordOffset(vm) requires 1 argument");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    uint64_t off = (nvm && nvm->vm && !nvm->destroyed) ? uk_irq_word_offset(nvm->vm) : 0;
    napi_value out = NULL;
    napi_create_double(env, (double)off, &out);
    return out;
}

static napi_value fn_get_linux_banner(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_err(env, "getLinuxBanner(vm) requires 1 argument");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    const char *banner = (nvm && nvm->vm && !nvm->destroyed) ? uk_linux_banner(nvm->vm) : NULL;
    if (!banner) {
        napi_value nul = NULL;
        napi_get_null(env, &nul);
        return nul;
    }
    napi_value out = NULL;
    napi_create_string_utf8(env, banner, NAPI_AUTO_LENGTH, &out);
    return out;
}

static napi_value fn_retain_rw_slice(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 3) {
        throw_err(env, "retainRwSlice(vm, offset, len) requires 3 arguments");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    double d_off = 0.0, d_len = 0.0;
    if (!nvm ||
        napi_get_value_double(env, argv[1], &d_off) != napi_ok ||
        napi_get_value_double(env, argv[2], &d_len) != napi_ok ||
        d_off < 0.0 || d_len <= 0.0) {
        napi_value nul = NULL;
        napi_get_null(env, &nul);
        return nul;
    }
    if (!nvm->vm || nvm->destroyed) {
        napi_value nul = NULL;
        napi_get_null(env, &nul);
        return nul;
    }

    uint64_t off = (uint64_t)d_off;
    uint64_t len = (uint64_t)d_len;
    void *handle = NULL;
    uint8_t *ptr = uk_arena_retain_rw_slice(nvm->vm, off, len, &handle);
    if (!ptr || !handle) {
        napi_value nul = NULL;
        napi_get_null(env, &nul);
        return nul;
    }

    tracked_buf_t *tb = (tracked_buf_t *)calloc(1, sizeof(*tb));
    if (!tb) {
        uk_arena_release_handle(handle);
        throw_err(env, "retainRwSlice: out of memory");
        return NULL;
    }
    tb->slice_handle = handle;
    tb->base = ptr;
    tb->is_slice = 1;
    node_a_inc(&g_live_bufs);

    napi_value ab = NULL;
    if (napi_create_external_arraybuffer(env, ptr, (size_t)len, tracked_buf_finalize, tb, &ab) != napi_ok) {
        node_a_dec(&g_live_bufs);
        free(tb);
        uk_arena_release_handle(handle);
        throw_err(env, "retainRwSlice: napi_create_external_arraybuffer failed");
        return NULL;
    }
    if (napi_create_reference(env, ab, 0, &tb->weak_ref) != napi_ok) {
        throw_err(env, "retainRwSlice: napi_create_reference failed");
        return NULL;
    }
    tracked_buf_link(nvm, tb);
    return ab;
}

static napi_value fn_atomic_load_u16(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_err(env, "atomicLoadU16(vm, gpa) requires 2 arguments");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    double d_gpa = 0.0;
    if (!nvm || napi_get_value_double(env, argv[1], &d_gpa) != napi_ok || d_gpa < 0.0) {
        throw_err(env, "atomicLoadU16: invalid arguments");
        return NULL;
    }
    uint32_t v = (nvm->vm && !nvm->destroyed) ? uk_atomic_load_u16(nvm->vm, (uint64_t)d_gpa) : 0U;
    napi_value out = NULL;
    napi_create_uint32(env, v, &out);
    return out;
}

static napi_value fn_atomic_store_u16(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 3) {
        throw_err(env, "atomicStoreU16(vm, gpa, val) requires 3 arguments");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    double d_gpa = 0.0;
    uint32_t val = 0;
    if (!nvm || napi_get_value_double(env, argv[1], &d_gpa) != napi_ok || d_gpa < 0.0 ||
        napi_get_value_uint32(env, argv[2], &val) != napi_ok) {
        throw_err(env, "atomicStoreU16: invalid arguments");
        return NULL;
    }
    if (nvm->vm && !nvm->destroyed) {
        uk_atomic_store_u16(nvm->vm, (uint64_t)d_gpa, (uint16_t)(val & 0xffffU));
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_atomic_load_u32(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_err(env, "atomicLoadU32(vm, gpa) requires 2 arguments");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    double d_gpa = 0.0;
    if (!nvm || napi_get_value_double(env, argv[1], &d_gpa) != napi_ok || d_gpa < 0.0) {
        throw_err(env, "atomicLoadU32: invalid arguments");
        return NULL;
    }
    uint32_t v = (nvm->vm && !nvm->destroyed) ? uk_atomic_load_u32(nvm->vm, (uint64_t)d_gpa) : 0U;
    napi_value out = NULL;
    napi_create_uint32(env, v, &out);
    return out;
}

static napi_value fn_atomic_store_u32(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 3) {
        throw_err(env, "atomicStoreU32(vm, gpa, val) requires 3 arguments");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    double d_gpa = 0.0;
    uint32_t val = 0;
    if (!nvm || napi_get_value_double(env, argv[1], &d_gpa) != napi_ok || d_gpa < 0.0 ||
        napi_get_value_uint32(env, argv[2], &val) != napi_ok) {
        throw_err(env, "atomicStoreU32: invalid arguments");
        return NULL;
    }
    if (nvm->vm && !nvm->destroyed) {
        uk_atomic_store_u32(nvm->vm, (uint64_t)d_gpa, val);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_atomic_and_u32(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 3) {
        throw_err(env, "atomicAndU32(vm, gpa, mask) requires 3 arguments");
        return NULL;
    }
    node_vm_t *nvm = unwrap_vm(env, argv[0]);
    double d_gpa = 0.0;
    uint32_t mask = 0;
    if (!nvm || napi_get_value_double(env, argv[1], &d_gpa) != napi_ok || d_gpa < 0.0 ||
        napi_get_value_uint32(env, argv[2], &mask) != napi_ok) {
        throw_err(env, "atomicAndU32: invalid arguments");
        return NULL;
    }
    uint32_t prev = (nvm->vm && !nvm->destroyed) ? uk_atomic_and_u32(nvm->vm, (uint64_t)d_gpa, mask) : 0U;
    napi_value out = NULL;
    napi_create_uint32(env, prev, &out);
    return out;
}

static napi_value fn_debug_stats(napi_env env, napi_callback_info info)
{
    (void)info;
    napi_value out = NULL;
    napi_create_object(env, &out);

    napi_value v_vms = NULL, v_bufs = NULL, v_priv = NULL, v_ws = NULL;
    napi_create_int32(env, node_a_load(&g_live_vms), &v_vms);
    napi_create_int32(env, node_a_load(&g_live_bufs), &v_bufs);

    uint64_t priv_bytes = 0, ws_bytes = 0;
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS_EX pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof(pmc))) {
        priv_bytes = (uint64_t)pmc.PrivateUsage;
        ws_bytes = (uint64_t)pmc.WorkingSetSize;
    }
#elif defined(__APPLE__)
    task_vm_info_data_t vm;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count) == KERN_SUCCESS) {
        priv_bytes = vm.phys_footprint;
        ws_bytes = vm.resident_size;
    }
#elif defined(__linux__)
    FILE *fp = fopen("/proc/self/status", "r");
    if (fp) {
        char line[256];
        uint64_t rss_anon_kb = 0, vm_rss_kb = 0;
        while (fgets(line, sizeof(line), fp)) {
            unsigned long long val = 0;
            if (strncmp(line, "RssAnon:", 8) == 0 && sscanf(line + 8, "%llu", &val) == 1) {
                rss_anon_kb = (uint64_t)val;
            } else if (strncmp(line, "VmRSS:", 6) == 0 && sscanf(line + 6, "%llu", &val) == 1) {
                vm_rss_kb = (uint64_t)val;
            }
        }
        fclose(fp);
        ws_bytes = vm_rss_kb * 1024ULL;
        priv_bytes = (rss_anon_kb > 0 ? rss_anon_kb : vm_rss_kb) * 1024ULL;
    }
#endif
    napi_create_double(env, (double)priv_bytes, &v_priv);
    napi_create_double(env, (double)ws_bytes, &v_ws);

    napi_set_named_property(env, out, "liveVms", v_vms);
    napi_set_named_property(env, out, "liveBuffers", v_bufs);
    napi_set_named_property(env, out, "privateBytes", v_priv);
    napi_set_named_property(env, out, "workingSetBytes", v_ws);
    return out;
}

static void set_fn(napi_env env, napi_value exports, const char *name, napi_callback cb)
{
    napi_value fn = NULL;
    napi_create_function(env, name, NAPI_AUTO_LENGTH, cb, NULL, &fn);
    napi_set_named_property(env, exports, name, fn);
}

static void set_u32(napi_env env, napi_value exports, const char *name, uint32_t val)
{
    napi_value v = NULL;
    napi_create_uint32(env, val, &v);
    napi_set_named_property(env, exports, name, v);
}

static napi_value init_addon(napi_env env, napi_value exports)
{
    set_fn(env, exports, "create", fn_create);
    set_fn(env, exports, "resume", fn_resume);
    set_fn(env, exports, "raiseIrqMask", fn_raise_irq_mask);
    set_fn(env, exports, "requestStop", fn_request_stop);
    set_fn(env, exports, "destroy", fn_destroy);
    set_fn(env, exports, "setRef", fn_set_ref);
    set_fn(env, exports, "getIrqWordOffset", fn_get_irq_word_offset);
    set_fn(env, exports, "getLinuxBanner", fn_get_linux_banner);
    set_fn(env, exports, "retainRwSlice", fn_retain_rw_slice);
    set_fn(env, exports, "atomicLoadU16", fn_atomic_load_u16);
    set_fn(env, exports, "atomicStoreU16", fn_atomic_store_u16);
    set_fn(env, exports, "atomicLoadU32", fn_atomic_load_u32);
    set_fn(env, exports, "atomicStoreU32", fn_atomic_store_u32);
    set_fn(env, exports, "atomicAndU32", fn_atomic_and_u32);
    set_fn(env, exports, "debugStats", fn_debug_stats);

    set_u32(env, exports, "EXIT_IDLE",  UK_EXIT_IDLE);
    set_u32(env, exports, "EXIT_YIELD", UK_EXIT_YIELD);
    set_u32(env, exports, "EXIT_HALT",  UK_EXIT_HALT);
    set_u32(env, exports, "EXIT_BUSY",  UK_EXIT_BUSY);
    set_u32(env, exports, "EXIT_ERROR", UK_EXIT_ERROR);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init_addon)
