/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#endif

#include <stddef.h>
#include <stdint.h>

#include "unkernel.h"
#include "uk_runtime_abi.h"

UK_STATIC_ASSERT(sizeof(uk_exit_t) == 16, "uk_exit_t must be 16 bytes");
UK_STATIC_ASSERT(sizeof(uk_host_ops_t) == 80, "uk_host_ops_t must be 80 bytes");
UK_STATIC_ASSERT(sizeof(uk_config_t) == 96, "uk_config_t must be 96 bytes");
UK_STATIC_ASSERT(offsetof(uk_config_t, dpdk) == 88, "uk_config_t.dpdk offset");
UK_STATIC_ASSERT(sizeof(uk_dpdk_config_t) == 96, "DPDK config size");
UK_STATIC_ASSERT(offsetof(uk_dpdk_config_t, port_workers) == 48, "DPDK port mask offset");
UK_STATIC_ASSERT(offsetof(uk_dpdk_config_t, rx_workers) == 64, "DPDK RX masks");
UK_STATIC_ASSERT(offsetof(uk_dpdk_config_t, tx_workers) == 80, "DPDK TX masks");

/* Platform lock and atomic primitives */
#ifdef _WIN32
typedef volatile LONG   uk_atomic_i32_t;
typedef volatile LONG64 uk_atomic_i64_t;
typedef SRWLOCK         uk_rwlock_t;
typedef SRWLOCK         uk_mutex_t;
typedef HANDLE          uk_thread_t;

#define UK_RWLOCK_INIT SRWLOCK_INIT

static inline void uk_rwlock_rdlock(uk_rwlock_t *l) { AcquireSRWLockShared(l); }
static inline void uk_rwlock_rdunlock(uk_rwlock_t *l) { ReleaseSRWLockShared(l); }
static inline void uk_rwlock_wrlock(uk_rwlock_t *l) { AcquireSRWLockExclusive(l); }
static inline void uk_rwlock_wrunlock(uk_rwlock_t *l) { ReleaseSRWLockExclusive(l); }

static inline void uk_mutex_init(uk_mutex_t *m) { InitializeSRWLock(m); }
static inline void uk_mutex_destroy(uk_mutex_t *m) { (void)m; }
static inline void uk_mutex_lock(uk_mutex_t *m) { AcquireSRWLockExclusive(m); }
static inline void uk_mutex_unlock(uk_mutex_t *m) { ReleaseSRWLockExclusive(m); }

static inline int32_t uk_a_load_i32(uk_atomic_i32_t *p) { return (int32_t)InterlockedCompareExchange(p, 0, 0); }
static inline int32_t uk_a_load_acq_i32(uk_atomic_i32_t *p) { return (int32_t)ReadAcquire(p); }
static inline int32_t uk_a_xchg_i32(uk_atomic_i32_t *p, int32_t v) { return (int32_t)InterlockedExchange(p, (LONG)v); }
static inline int32_t uk_a_cas_i32(uk_atomic_i32_t *p, int32_t expected, int32_t desired)
{
    return (int32_t)InterlockedCompareExchange(p, (LONG)desired, (LONG)expected);
}
static inline int32_t uk_a_inc_i32(uk_atomic_i32_t *p) { return (int32_t)InterlockedIncrement(p); }
static inline int32_t uk_a_dec_i32(uk_atomic_i32_t *p) { return (int32_t)InterlockedDecrement(p); }
static inline uint32_t uk_a_or_u32(void *p, uint32_t mask)
{
    return (uint32_t)InterlockedOr((volatile LONG *)p, (LONG)mask);
}
static inline uint32_t uk_a_and_u32(void *p, uint32_t mask)
{
    return (uint32_t)InterlockedAnd((volatile LONG *)p, (LONG)mask);
}
static inline uint16_t uk_a_load_acq_u16(const void *p)
{
    return (uint16_t)ReadAcquire16((const volatile SHORT *)p);
}
static inline void uk_a_store_rel_u16(void *p, uint16_t val)
{
    WriteRelease16((volatile SHORT *)p, (SHORT)val);
}
static inline uint32_t uk_a_load_acq_u32(const void *p)
{
    return (uint32_t)ReadAcquire((const volatile LONG *)p);
}
static inline void uk_a_store_rel_u32(void *p, uint32_t val)
{
    WriteRelease((volatile LONG *)p, (LONG)val);
}
static inline int64_t uk_a_load_i64(uk_atomic_i64_t *p)
{
    return (int64_t)InterlockedCompareExchange64(p, 0, 0);
}
static inline int64_t uk_a_cas_i64(uk_atomic_i64_t *p, int64_t expected, int64_t desired)
{
    return (int64_t)InterlockedCompareExchange64(p, (LONG64)desired, (LONG64)expected);
}
static inline void *uk_a_load_ptr(void * volatile *p)
{
    return InterlockedCompareExchangePointer((PVOID volatile *)p, NULL, NULL);
}
static inline void *uk_a_xchg_ptr(void * volatile *p, void *v)
{
    return InterlockedExchangePointer((PVOID volatile *)p, (PVOID)v);
}
#else
typedef int32_t         uk_atomic_i32_t;
typedef int64_t         uk_atomic_i64_t;
typedef pthread_rwlock_t uk_rwlock_t;
typedef pthread_mutex_t uk_mutex_t;
typedef pthread_t       uk_thread_t;

#define UK_RWLOCK_INIT PTHREAD_RWLOCK_INITIALIZER

static inline void uk_rwlock_rdlock(uk_rwlock_t *l) { pthread_rwlock_rdlock(l); }
static inline int  uk_rwlock_tryrdlock(uk_rwlock_t *l) { return pthread_rwlock_tryrdlock(l); }
static inline void uk_rwlock_rdunlock(uk_rwlock_t *l) { pthread_rwlock_unlock(l); }
static inline void uk_rwlock_wrlock(uk_rwlock_t *l) { pthread_rwlock_wrlock(l); }
static inline void uk_rwlock_wrunlock(uk_rwlock_t *l) { pthread_rwlock_unlock(l); }

static inline void uk_mutex_init(uk_mutex_t *m) { pthread_mutex_init(m, NULL); }
static inline void uk_mutex_destroy(uk_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void uk_mutex_lock(uk_mutex_t *m) { pthread_mutex_lock(m); }
static inline void uk_mutex_unlock(uk_mutex_t *m) { pthread_mutex_unlock(m); }

static inline int32_t uk_a_load_i32(uk_atomic_i32_t *p) { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }
static inline int32_t uk_a_load_acq_i32(uk_atomic_i32_t *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
static inline int32_t uk_a_xchg_i32(uk_atomic_i32_t *p, int32_t v) { return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST); }
static inline int32_t uk_a_cas_i32(uk_atomic_i32_t *p, int32_t expected, int32_t desired)
{
    int32_t e = expected;
    __atomic_compare_exchange_n(p, &e, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return e;
}
static inline int32_t uk_a_inc_i32(uk_atomic_i32_t *p) { return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST); }
static inline int32_t uk_a_dec_i32(uk_atomic_i32_t *p) { return __atomic_sub_fetch(p, 1, __ATOMIC_SEQ_CST); }
static inline uint32_t uk_a_or_u32(void *p, uint32_t mask)
{
    return __atomic_fetch_or((uint32_t *)p, mask, __ATOMIC_SEQ_CST);
}
static inline uint32_t uk_a_and_u32(void *p, uint32_t mask)
{
    return __atomic_fetch_and((uint32_t *)p, mask, __ATOMIC_SEQ_CST);
}
static inline uint16_t uk_a_load_acq_u16(const void *p)
{
    return __atomic_load_n((const uint16_t *)p, __ATOMIC_ACQUIRE);
}
static inline void uk_a_store_rel_u16(void *p, uint16_t val)
{
    __atomic_store_n((uint16_t *)p, val, __ATOMIC_RELEASE);
}
static inline uint32_t uk_a_load_acq_u32(const void *p)
{
    return __atomic_load_n((const uint32_t *)p, __ATOMIC_ACQUIRE);
}
static inline void uk_a_store_rel_u32(void *p, uint32_t val)
{
    __atomic_store_n((uint32_t *)p, val, __ATOMIC_RELEASE);
}
static inline int64_t uk_a_load_i64(uk_atomic_i64_t *p) { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }
static inline int64_t uk_a_cas_i64(uk_atomic_i64_t *p, int64_t expected, int64_t desired)
{
    int64_t e = expected;
    __atomic_compare_exchange_n(p, &e, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return e;
}
static inline void *uk_a_load_ptr(void * volatile *p)
{
    return __atomic_load_n(p, __ATOMIC_SEQ_CST);
}
static inline void *uk_a_xchg_ptr(void * volatile *p, void *v)
{
    return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST);
}
#endif

/* Must match offsets hard-coded in native/arch/ */
typedef struct uk_vcpu_ctx {
    uint64_t central_sp;    /* +0x00 */
    uint64_t kernel_sp;     /* +0x08 */
    uint64_t entry_va;      /* +0x10 */
    uint64_t boot_info_va;  /* +0x18 */
    uint64_t active_req;    /* +0x20 */
    int64_t  yield_ret;     /* +0x28 */
    uint32_t started;       /* +0x30 */
    uint32_t _pad;          /* +0x34 */
} uk_vcpu_ctx_t;

UK_STATIC_ASSERT(offsetof(uk_vcpu_ctx_t, central_sp) == 0x00, "central_sp offset");
UK_STATIC_ASSERT(offsetof(uk_vcpu_ctx_t, kernel_sp) == 0x08, "kernel_sp offset");
UK_STATIC_ASSERT(offsetof(uk_vcpu_ctx_t, entry_va) == 0x10, "entry_va offset");
UK_STATIC_ASSERT(offsetof(uk_vcpu_ctx_t, boot_info_va) == 0x18, "boot_info_va offset");
UK_STATIC_ASSERT(offsetof(uk_vcpu_ctx_t, active_req) == 0x20, "active_req offset");
UK_STATIC_ASSERT(offsetof(uk_vcpu_ctx_t, yield_ret) == 0x28, "yield_ret offset");
UK_STATIC_ASSERT(offsetof(uk_vcpu_ctx_t, started) == 0x30, "started offset");

/* Implemented in native/arch/ */
void    uk_arch_enter(uk_vcpu_ctx_t *vcpu);
int64_t uk_arch_yield(uint64_t host_vcpu, struct uk_yield_req *req);

/* Refcounted contiguous RAM arena */
typedef struct uk_arena {
    uk_atomic_i32_t  refcnt;
    uint8_t         *base;
    uint64_t         size;
    uint64_t         rw_start;
    uint64_t         alignment;
    size_t           code_prefix;
    size_t           mapping_size; /* includes code prefix and any HugeTLB tail padding */
#ifdef __linux__
    int              dpdk;
#endif
#ifdef UK_IOS
    uk_mutex_t       report_lock;
    struct uk_view  *views;
    uint64_t         report_start;
    uint64_t         batches, remapped, report_ns;
    uk_atomic_i32_t  mapping_lost;
    uk_atomic_i32_t  vcpus;
#ifdef UK_TEST_REPORT
    int observe, inject, injected;
#endif
#endif
    struct uk_arena *next;
} uk_arena_t;

#define UK_MAX_CPUS 64U

typedef struct uk_vcpu {
    uk_vcpu_ctx_t    ctx;          /* MUST be offset 0 (aliased as uk_vcpu_ctx_t*) */
    struct uk_vm    *vm;
    uint32_t         cpu_id;
    uint32_t         release_on_exit; /* only the secondary itself accesses this */
    uint64_t         irq_word_gpa;
    uk_thread_t      thread;
    uk_atomic_i32_t  thread_active;
    uk_atomic_i32_t  running;
    void * volatile  wait_addr;
} uk_vcpu_t;

UK_STATIC_ASSERT(offsetof(uk_vcpu_t, ctx) == 0, "uk_vcpu_t.ctx must be at offset 0");

typedef enum uk_vm_state {
    UK_STATE_IDLE        = 0,
    UK_STATE_RUNNING     = 1,
    UK_STATE_HALTED      = 3,
    UK_STATE_DESTROYING  = 4,
} uk_vm_state_t;

struct uk_bpf_pool;
#ifndef UK_IOS
struct uk_bpf_pool *uk_bpf_pool_create(const uk_arena_t *arena, uint64_t page);
void uk_bpf_pool_destroy(struct uk_bpf_pool *pool);
int64_t uk_bpf_code(struct uk_bpf_pool *pool, uint64_t op, uint64_t address, uint64_t bytes);
#endif

struct uk_vm {
#ifdef __linux__
    struct uk_dpdk_vm *dpdk;
#endif
    uk_arena_t      *arena;
    struct uk_bpf_pool *bpf_pool;
#ifdef __linux__
    struct uk_native *native;
    void            *native_ring_ctrl;
    int              native_ring_fd;
    uint32_t         vcpu_poll_ns;
    uint32_t         vcpu_poll_max_ns;
    int              vcpu_poll_init;
#endif
    struct uk_syscalls *syscalls;
    uk_atomic_i32_t  refs; /* destroy/resume owner plus active external callbacks */
    uk_vcpu_t       *vcpus;
    uint32_t         nr_cpus;
    uint32_t         image_flags;
    uint32_t         cfg_flags;
    uk_host_ops_t    ops;
    uk_atomic_i32_t  state;
    uk_atomic_i32_t  stop_requested;
    uk_atomic_i32_t  irq_waiters;
    uk_atomic_i32_t  sec_io_pending;
    uk_atomic_i64_t  sec_halt_state; /* 0 = none; (1LL<<32) | (uint32_t)code */
    uk_atomic_i64_t  sec_halt_status; /* 0 = none; (1LL<<32) | (uint32_t)wait_status */
    uk_atomic_i64_t  host_irqs_gpa;
    uint64_t         linux_banner_gpa;
    uint64_t         prof_gpa;
    uint64_t         secondary_entry_va;
    uint64_t         host_stage_gpa;
    uint64_t         host_stage_size;
    int32_t          halt_code;
    int64_t          halt_status;

    /* Secondary CPU console/panic output buffers drained on CPU 0 Central Stack */
    uk_mutex_t       sec_io_lock;
    uint8_t         *sec_con_buf;
    size_t           sec_con_len;
    size_t           sec_con_cap;
    uint8_t         *sec_panic_buf;
    size_t           sec_panic_len;
    size_t           sec_panic_cap;
};

/* Runtime ownership and syscall dispatch. */
#ifdef __linux__
int64_t vm_native_call(uk_vm_t *vm, uint32_t cpu, const struct uk_yield_req *req);
#ifdef UK_SHARED_KWBOX
const uint8_t *vm_shared_kwbox(uint32_t *len);
#endif
int vm_native_mount(uk_vm_t *vm);
int vm_native_set_rootfs(uk_vm_t *vm, uint64_t export_id, int read_only);
int vm_native_exec_fd(uk_vm_t *vm, uint64_t token);
int vm_native_resolve_fd(uk_vm_t *vm, uint64_t token);
int vm_native_mmap_fd(uk_vm_t *vm, uint64_t token, int require_exec, int shared_write);
int vm_native_export_dir_fd(uk_vm_t *vm, uint64_t export_id);
void vm_native_stop(uk_vm_t *vm);
void vm_native_join(uk_vm_t *vm);
void vm_native_free(uk_vm_t *vm);
#endif
void vm_release(uk_vm_t *vm);
int vm_begin_notify(uk_vm_t *vm);
void vm_end_notify(uk_vm_t *vm);
void vm_close_notifications(uk_vm_t *vm);
int vm_prepare_syscalls(uk_vm_t *vm, uk_config_t *cfg, const uk_syscall_table_t *table,
                        char *err, uint64_t cap);
int vm_attach_syscalls(uk_vm_t *vm, struct uk_boot_info *boot, char *err, uint64_t cap);
void vm_stop_syscalls(uk_vm_t *vm);
void vm_detach_syscalls(uk_vm_t *vm);
void vm_free_syscalls(uk_vm_t *vm);
void vm_handle_syscall(uk_vm_t *vm, uk_vcpu_t *cpu, struct uk_yield_req *req);
int validate_rw_range(const uk_arena_t *a, uint64_t gpa, uint64_t len);

void uk_set_err(char *buf, uint64_t cap, const char *fmt, ...);

/* Arena helpers (native/memory/arena.c) */
#define UK_BPF_FAR_PREFIX (UK_BPF_POOL_BYTES + (128U << 20))
uk_arena_t *uk_arena_alloc(const uk_config_t *cfg, uint64_t min_align, uint64_t image_end,
                           char *err, uint64_t err_cap);
void        uk_arena_ref(uk_arena_t *arena);
void        uk_arena_unref(uk_arena_t *arena);
uk_arena_t *uk_arena_find_by_base(uint8_t *base);
int         uk_arena_find_by_rip(uint64_t rip, uint64_t *out_base, uint64_t *out_offset);

/* ELF64 PIE loader (native/memory/elf_loader.c) */
typedef struct uk_elf_loaded {
    uk_arena_t           *arena;
    uint64_t              entry_va;
    uint64_t              boot_info_va;
    uint64_t              boot_stack_top_va;
    struct uk_image_info  image_info;
} uk_elf_loaded_t;

int uk_boot_layout(const uk_config_t *cfg, uk_vcpu_ctx_t *cpu0, uk_elf_loaded_t *out,
                   uk_arena_t *arena, struct uk_image_info img_info, uint64_t entry,
                   uint64_t max_load_end, uint64_t page, char *err, uint64_t err_cap);
#ifdef UK_IOS
uk_arena_t *uk_arena_borrow(uint8_t *base, uint64_t size, uint64_t rw,
                            char *err, uint64_t err_cap);
struct uk_view {
    uk_arena_t *arena;
    uint64_t start, end;
    struct uk_view *next;
};
int uk_report_free(uk_arena_t *a, uint64_t vec, uint64_t count, uint64_t req);
void uk_macho_discard(uk_arena_t *a);
void uk_ios_snapshot(uint64_t *values);
int uk_stack_aligned(uintptr_t base, uint32_t flags);
int uk_macho_matches(const void *header);
int uk_macho_load(const uk_config_t *cfg, uk_vcpu_ctx_t *cpu0, uk_elf_loaded_t *out,
                  char *err, uint64_t err_cap);
#define uk_load_image uk_macho_load
#else
#define uk_load_image uk_elf_load
int uk_elf_load(const uk_config_t *cfg, uk_vcpu_ctx_t *cpu0, uk_elf_loaded_t *out,
                char *err, uint64_t err_cap);

#endif

/* Crash diagnostics (native/runtime/veh.c: Windows VEH / Linux signal handler) */
void uk_veh_ensure_installed(void);
