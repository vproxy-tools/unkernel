/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>
#include <stdint.h>

#include "unkernel.h"
#include "uk_runtime_abi.h"

UK_STATIC_ASSERT(sizeof(uk_exit_t) == 16, "uk_exit_t must be 16 bytes");
UK_STATIC_ASSERT(sizeof(uk_host_ops_t) == 80, "uk_host_ops_t must be 80 bytes");
UK_STATIC_ASSERT(sizeof(uk_config_t) == 72, "uk_config_t must be 72 bytes");

/* Must match offsets hard-coded in native/arch/win64_x86_64.asm */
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

/* Implemented in native/arch/win64_x86_64.asm */
void    uk_arch_enter(uk_vcpu_ctx_t *vcpu);
int64_t uk_arch_yield(uint64_t host_vcpu, struct uk_yield_req *req);

/* Refcounted contiguous RAM arena */
typedef struct uk_arena {
    volatile LONG    refcnt;
    uint8_t         *base;
    uint64_t         size;
    uint64_t         rw_start;
    uint64_t         alignment;
    struct uk_arena *next;
} uk_arena_t;

#define UK_MAX_CPUS 32U

typedef struct uk_vcpu {
    uk_vcpu_ctx_t   ctx;          /* MUST be offset 0 (aliased as uk_vcpu_ctx_t*) */
    struct uk_vm   *vm;
    uint32_t        cpu_id;
    uint32_t        _pad;
    uint64_t        irq_word_gpa;
    HANDLE          thread;
    volatile LONG   running;
    volatile void  *wait_addr;
} uk_vcpu_t;

UK_STATIC_ASSERT(offsetof(uk_vcpu_t, ctx) == 0, "uk_vcpu_t.ctx must be at offset 0");

typedef enum uk_vm_state {
    UK_STATE_IDLE        = 0,
    UK_STATE_RUNNING     = 1,
    UK_STATE_IN_CALLBACK = 2,
    UK_STATE_HALTED      = 3,
    UK_STATE_DESTROYING  = 4,
} uk_vm_state_t;

struct uk_vm {
    uk_arena_t    *arena;
    uk_vcpu_t      vcpus[UK_MAX_CPUS];
    uint32_t       nr_cpus;
    uint32_t       image_flags;
    uk_host_ops_t  ops;
    volatile LONG   state;
    volatile LONG   stop_requested;
    volatile LONG   destroy_deferred;
    volatile LONG64 sec_halt_state; /* 0 = none; (1LL<<32) | (uint32_t)code */
    uint64_t        host_irqs_gpa;
    uint64_t       linux_banner_gpa;
    uint64_t       prof_gpa;
    uint64_t       secondary_entry_va;
    uint64_t       host_stage_gpa;
    uint64_t       host_stage_size;
    int32_t        halt_code;

    /* Secondary CPU console/panic output buffers drained on CPU 0 Central Stack */
    SRWLOCK        sec_io_lock;
    uint8_t       *sec_con_buf;
    size_t         sec_con_len;
    size_t         sec_con_cap;
    uint8_t       *sec_panic_buf;
    size_t         sec_panic_len;
    size_t         sec_panic_cap;
};

/* Error formatting helper */
void uk_set_err(char *buf, uint64_t cap, const char *fmt, ...);

/* Arena helpers (native/memory/arena.c) */
uk_arena_t *uk_arena_alloc(uint64_t size, uint64_t min_align, int force_high,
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

int uk_elf_load(const uk_config_t *cfg, uk_vcpu_ctx_t *cpu0, uk_elf_loaded_t *out,
                char *err, uint64_t err_cap);

/* VEH diagnostics (native/runtime/veh.c) */
void uk_veh_ensure_installed(void);
