/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#ifndef _WIN32

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif

#include "bridge_unix.h"
#include "uk_host_syscall.h"

/* Go //export callbacks defined in lib_unix.go */
extern void     ukGoNotify(uintptr_t ud);
extern int64_t  ukGoConsoleWrite(uintptr_t ud, uint64_t src_gpa, uint64_t len);
extern int64_t  ukGoConsoleRead(uintptr_t ud, uint64_t dst_gpa, uint64_t len);
extern uint32_t ukGoConsoleSize(uintptr_t ud);
extern void     ukGoPanicWrite(uintptr_t ud, uint64_t src_gpa, uint64_t len);
extern int32_t  ukGoDeviceCall(uintptr_t ud, uintptr_t req_ptr);

static void cb_notify(void *ud)
{
    ukGoNotify((uintptr_t)ud);
}

static int64_t cb_console_write(void *ud, uint64_t src_gpa, uint64_t len)
{
    return ukGoConsoleWrite((uintptr_t)ud, src_gpa, len);
}

static int64_t cb_console_read(void *ud, uint64_t dst_gpa, uint64_t len)
{
    return ukGoConsoleRead((uintptr_t)ud, dst_gpa, len);
}

static uint32_t cb_console_size(void *ud)
{
    return ukGoConsoleSize((uintptr_t)ud);
}

static void cb_panic_write(void *ud, uint64_t src_gpa, uint64_t len)
{
    ukGoPanicWrite((uintptr_t)ud, src_gpa, len);
}

static int32_t cb_device_call(void *ud, uk_device_req_t *req)
{
    return ukGoDeviceCall((uintptr_t)ud, (uintptr_t)req);
}

uint32_t uk_unix_current_tid(void)
{
#ifdef __linux__
    return (uint32_t)syscall(SYS_gettid);
#elif defined(__APPLE__)
    uint64_t tid = 0;
    pthread_threadid_np(NULL, &tid);
    return (uint32_t)tid;
#else
    return (uint32_t)(uintptr_t)pthread_self();
#endif
}

static void set_err(char *buf, size_t cap, const char *msg)
{
    if (!buf || cap == 0)
        return;
    snprintf(buf, cap, "%s", msg ? msg : "unknown error");
}

#ifndef UK_IOS
#define RESOLVE_SYM(dst, name) do { \
    dlerror(); \
    void *sym = dlsym(h, #name); \
    const char *e = dlerror(); \
    if (!sym || e) { \
        if (err_buf && err_cap > 0) \
            snprintf(err_buf, err_cap, "resolve %s: %s", #name, e ? e : "not found"); \
        dlclose(h); \
        return -1; \
    } \
    memcpy(&(dst), &sym, sizeof(sym)); \
} while (0)

#else
#define RESOLVE_SYM(dst, name) ((dst) = (name))
#endif

int uk_unix_load(const char *path, uk_unix_lib_t *out, char *err_buf, size_t err_cap)
{
    memset(out, 0, sizeof(*out));
#ifndef UK_IOS
    dlerror();
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        set_err(err_buf, err_cap, dlerror());
        return -1;
    }

    out->dl_handle = h;
#endif

    RESOLVE_SYM(out->p_create,                uk_create);
    RESOLVE_SYM(out->p_create_with_syscalls,  uk_create_with_syscalls);
    RESOLVE_SYM(out->p_init_all,              uk_host_syscalls_init_all);
    RESOLVE_SYM(out->p_request_stop,          uk_request_stop);
    RESOLVE_SYM(out->p_destroy,               uk_destroy);
    RESOLVE_SYM(out->p_arena_retain,          uk_arena_retain);
    RESOLVE_SYM(out->p_arena_release,         uk_arena_release);
    RESOLVE_SYM(out->p_arena_retain_rw_slice, uk_arena_retain_rw_slice);
    RESOLVE_SYM(out->p_arena_release_handle,  uk_arena_release_handle);
    RESOLVE_SYM(out->p_irq_word_offset,       uk_irq_word_offset);
    RESOLVE_SYM(out->p_linux_banner,          uk_linux_banner);
    RESOLVE_SYM(out->p_resume_out,            uk_resume_out);
    RESOLVE_SYM(out->p_raise_irq_mask,        uk_raise_irq_mask);
    RESOLVE_SYM(out->p_atomic_load_u16,       uk_atomic_load_u16);
    RESOLVE_SYM(out->p_atomic_store_u16,      uk_atomic_store_u16);
    RESOLVE_SYM(out->p_atomic_load_u32,       uk_atomic_load_u32);
    RESOLVE_SYM(out->p_atomic_store_u32,      uk_atomic_store_u32);
    RESOLVE_SYM(out->p_atomic_and_u32,        uk_atomic_and_u32);

    return 0;
}

/* Optional symbol so an older runtime still works without --native-lib. */
int uk_unix_add_native_lib(const uk_unix_lib_t *lib, uintptr_t vm, const char *host, const char *target)
{
#ifdef __linux__
    int (*add)(uk_vm_t *, const char *, const char *);
    void *sym = dlsym(lib->dl_handle, "uk_add_native_lib");
    if (sym) {
        memcpy(&add, &sym, sizeof(add));
        return add((uk_vm_t *)vm, host, target);
    }
#endif
    return -ENOSYS;
}

uintptr_t uk_unix_create(const uk_unix_lib_t *lib,
                         int network,
                         const uk_file_export_t *exports, uint32_t count,
                         uint32_t nr_cpus,
                         uint64_t memory_bytes,
                         const char *kernel_path,
                         const char *initrd_path,
                         const uint8_t *initrd_bytes,
                         uint64_t initrd_len,
                         const uint8_t *boot_spec,
                         uint64_t boot_spec_len,
                         const char *cmdline,
                         uintptr_t vm_id,
                         uint32_t flags,
                         const uk_dpdk_config_t *dpdk,
                         char *err_buf,
                         uint64_t err_cap)
{
    uk_host_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.user_data     = (void *)vm_id;
    ops.notify        = cb_notify;
    ops.console_write = cb_console_write;
    ops.console_read  = cb_console_read;
    ops.console_size  = cb_console_size;
    ops.panic_write   = cb_panic_write;
    ops.device_call   = cb_device_call;

    uk_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.abi_version  = UK_PUBLIC_ABI_VERSION;
    cfg.nr_cpus      = nr_cpus;
    cfg.memory_bytes = memory_bytes;
    cfg.kernel_path  = kernel_path;
    cfg.initrd_path  = initrd_path;
    cfg.initrd_bytes = initrd_bytes;
    cfg.initrd_len   = initrd_len;
    cfg.boot_spec    = boot_spec;
    cfg.boot_spec_len = boot_spec_len;
    cfg.cmdline      = cmdline;
    cfg.ops          = &ops;
    cfg.flags        = flags;
    cfg.dpdk         = dpdk;

    if (network || count) {
        uk_syscall_table_t table;
        uk_file_syscalls_t file;
        if (lib->p_init_all(&table) || !table.socket || !table.file ||
            table.socket->struct_size != sizeof(*table.socket) ||
            table.file->struct_size != sizeof(file)) {
            set_err(err_buf, err_cap, "invalid built-in syscall table");
            return 0;
        }
        if (!network)
            table.socket = NULL;
        if (count) {
            file = *table.file;
            file.exports = exports;
            file.export_count = count;
            table.file = &file;
        } else {
            table.file = NULL;
        }
        return (uintptr_t)lib->p_create_with_syscalls(&cfg, &table, err_buf, err_cap);
    }
    uk_vm_t *vm = lib->p_create(&cfg, err_buf, err_cap);
    return (uintptr_t)vm;
}

void uk_unix_request_stop(const uk_unix_lib_t *lib, uintptr_t vm)
{
    lib->p_request_stop((uk_vm_t *)vm);
}

void uk_unix_destroy(const uk_unix_lib_t *lib, uintptr_t vm)
{
    lib->p_destroy((uk_vm_t *)vm);
}

uintptr_t uk_unix_arena_retain(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t *out_size, uint64_t *out_rw_start)
{
    return (uintptr_t)lib->p_arena_retain((uk_vm_t *)vm, out_size, out_rw_start);
}

void uk_unix_arena_release(const uk_unix_lib_t *lib, uintptr_t base)
{
    lib->p_arena_release((uint8_t *)base);
}

uintptr_t uk_unix_arena_retain_rw_slice(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t offset, uint64_t length, uintptr_t *out_handle)
{
    void *h = NULL;
    uint8_t *p = lib->p_arena_retain_rw_slice((uk_vm_t *)vm, offset, length, &h);
    if (out_handle)
        *out_handle = (uintptr_t)h;
    return (uintptr_t)p;
}

void uk_unix_arena_release_handle(const uk_unix_lib_t *lib, uintptr_t handle)
{
    lib->p_arena_release_handle((void *)handle);
}

uint64_t uk_unix_irq_word_offset(const uk_unix_lib_t *lib, uintptr_t vm)
{
    return lib->p_irq_word_offset((uk_vm_t *)vm);
}

const char *uk_unix_linux_banner(const uk_unix_lib_t *lib, uintptr_t vm)
{
    return lib->p_linux_banner((uk_vm_t *)vm);
}

void uk_unix_resume_out(const uk_unix_lib_t *lib, uintptr_t vm, uk_exit_t *out)
{
    lib->p_resume_out((uk_vm_t *)vm, out);
}

void uk_unix_raise_irq_mask(const uk_unix_lib_t *lib, uintptr_t vm, uint32_t mask)
{
    lib->p_raise_irq_mask((uk_vm_t *)vm, mask);
}

uint16_t uk_unix_atomic_load_u16(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa)
{
    return lib->p_atomic_load_u16((uk_vm_t *)vm, gpa);
}

void uk_unix_atomic_store_u16(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa, uint16_t val)
{
    lib->p_atomic_store_u16((uk_vm_t *)vm, gpa, val);
}

uint32_t uk_unix_atomic_load_u32(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa)
{
    return lib->p_atomic_load_u32((uk_vm_t *)vm, gpa);
}

void uk_unix_atomic_store_u32(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa, uint32_t val)
{
    lib->p_atomic_store_u32((uk_vm_t *)vm, gpa, val);
}

uint32_t uk_unix_atomic_and_u32(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa, uint32_t mask)
{
    return lib->p_atomic_and_u32((uk_vm_t *)vm, gpa, mask);
}

#endif /* !_WIN32 */
