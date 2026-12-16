/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"

#include <bcrypt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LARGE_INTEGER g_qpc_freq;
static INIT_ONCE     g_qpc_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK qpc_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once; (void)param; (void)ctx;
    QueryPerformanceFrequency(&g_qpc_freq);
    return TRUE;
}

static uint64_t native_clock_monotonic_ns(void)
{
    InitOnceExecuteOnce(&g_qpc_once, qpc_init_cb, NULL, NULL);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t t = (uint64_t)now.QuadPart;
    uint64_t f = (uint64_t)g_qpc_freq.QuadPart;
    if (f == 0)
        return 0;
    return (t / f) * 1000000000ULL + ((t % f) * 1000000000ULL) / f;
}

static uint64_t native_clock_realtime_ns(void)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t epoch_diff_100ns = 116444736000000000ULL;
    if (ticks < epoch_diff_100ns)
        return 0;
    return (ticks - epoch_diff_100ns) * 100ULL;
}

static int32_t native_random_get(uk_arena_t *arena, uint64_t dst_gpa, uint64_t len)
{
    if (len == 0)
        return 0;
    if (dst_gpa < arena->rw_start || dst_gpa > arena->size || len > arena->size - dst_gpa)
        return -14; /* -EFAULT */
    uint64_t done = 0;
    while (done < len) {
        ULONG chunk = (len - done > 0x40000000ULL) ? 0x40000000UL : (ULONG)(len - done);
        NTSTATUS st = BCryptGenRandom(NULL, arena->base + dst_gpa + done, chunk,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st != 0)
            return -5; /* -EIO */
        done += chunk;
    }
    return 0;
}

void uk_set_err(char *buf, uint64_t cap, const char *fmt, ...)
{
    if (!buf || cap == 0)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, (size_t)cap, fmt, ap);
    va_end(ap);
    buf[cap - 1] = '\0';
}

static void vm_finalize_free(uk_vm_t *vm)
{
    uk_arena_t *a = vm->arena;
    vm->arena = NULL;
    free(vm);
    uk_arena_unref(a);
}

UK_API uk_vm_t *uk_create(const uk_config_t *cfg, char *err_buf, uint64_t err_cap)
{
    if (!cfg) {
        uk_set_err(err_buf, err_cap, "cfg is NULL");
        return NULL;
    }
    if (cfg->abi_version != UK_PUBLIC_ABI_VERSION) {
        uk_set_err(err_buf, err_cap, "uk_config.abi_version mismatch: got %u expected %u",
                   cfg->abi_version, UK_PUBLIC_ABI_VERSION);
        return NULL;
    }
    if (!cfg->kernel_path || cfg->kernel_path[0] == '\0') {
        uk_set_err(err_buf, err_cap, "uk_config.kernel_path is required");
        return NULL;
    }
    if (cfg->nr_cpus > 1) {
        uk_set_err(err_buf, err_cap, "SMP (nr_cpus=%u) is deferred to M5", cfg->nr_cpus);
        return NULL;
    }

    uk_veh_ensure_installed();

    uk_vm_t *vm = (uk_vm_t *)calloc(1, sizeof(*vm));
    if (!vm) {
        uk_set_err(err_buf, err_cap, "out of memory allocating uk_vm_t");
        return NULL;
    }

    if (cfg->ops)
        vm->ops = *cfg->ops;

    uk_elf_loaded_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    if (uk_elf_load(cfg, &vm->cpu0, &loaded, err_buf, err_cap) != 0) {
        free(vm);
        return NULL;
    }

    vm->arena              = loaded.arena;
    vm->cpu0.entry_va      = loaded.entry_va;
    vm->cpu0.boot_info_va  = loaded.boot_info_va;
    vm->cpu0.kernel_sp     = loaded.boot_stack_top_va;
    vm->cpu0.started       = 0;
    vm->state              = UK_STATE_IDLE;
    return vm;
}

UK_API void uk_request_stop(uk_vm_t *vm)
{
    if (!vm)
        return;
    InterlockedExchange(&vm->stop_requested, 1);
    if (vm->ops.notify)
        vm->ops.notify(vm->ops.user_data);
}

UK_API void uk_destroy(uk_vm_t *vm)
{
    if (!vm)
        return;
    InterlockedExchange(&vm->stop_requested, 1);

    for (;;) {
        LONG cur = InterlockedCompareExchange(&vm->state, 0, 0);
        if (cur == UK_STATE_IDLE || cur == UK_STATE_HALTED) {
            if (InterlockedCompareExchange(&vm->state, UK_STATE_DESTROYING, cur) == cur) {
                vm_finalize_free(vm);
                return;
            }
            continue;
        }
        if (cur == UK_STATE_RUNNING || cur == UK_STATE_IN_CALLBACK) {
            /* Deferred until uk_resume() unwinds back to host */
            InterlockedExchange(&vm->destroy_deferred, 1);
            return;
        }
        /* Already destroying */
        return;
    }
}

UK_API uint8_t *uk_arena_retain(uk_vm_t *vm, uint64_t *out_size, uint64_t *out_rw_start)
{
    if (!vm || !vm->arena)
        return NULL;
    uk_arena_ref(vm->arena);
    if (out_size)
        *out_size = vm->arena->size;
    if (out_rw_start)
        *out_rw_start = vm->arena->rw_start;
    return vm->arena->base;
}

UK_API void uk_arena_release(uint8_t *arena_base)
{
    if (!arena_base)
        return;
    uk_arena_t *a = uk_arena_find_by_base(arena_base);
    if (a)
        uk_arena_unref(a);
}

UK_API uint8_t *uk_arena_retain_rw_slice(uk_vm_t *vm, uint64_t offset, uint64_t len, void **out_handle)
{
    if (out_handle)
        *out_handle = NULL;
    if (!vm || !vm->arena || len == 0)
        return NULL;
    uk_arena_t *a = vm->arena;
    if (offset < a->rw_start || offset > a->size || len > a->size - offset)
        return NULL;
    uk_arena_ref(a);
    if (out_handle)
        *out_handle = a;
    return a->base + offset;
}

UK_API void uk_arena_release_handle(void *arena_handle)
{
    if (arena_handle)
        uk_arena_unref((uk_arena_t *)arena_handle);
}

UK_API uint64_t uk_irq_word_offset(uk_vm_t *vm)
{
    return vm ? vm->host_irqs_gpa : 0;
}

UK_API const char *uk_linux_banner(uk_vm_t *vm)
{
    if (!vm || !vm->arena || vm->linux_banner_gpa == 0)
        return NULL;
    if (vm->linux_banner_gpa >= vm->arena->size)
        return NULL;
    return (const char *)(vm->arena->base + vm->linux_banner_gpa);
}

UK_API void uk_raise_irq_mask(uk_vm_t *vm, uint32_t irq_mask)
{
    if (!vm || !vm->arena || irq_mask == 0)
        return;
    if (vm->host_irqs_gpa >= vm->arena->rw_start &&
        vm->host_irqs_gpa + sizeof(uint32_t) <= vm->arena->size) {
        volatile LONG *word = (volatile LONG *)(vm->arena->base + vm->host_irqs_gpa);
        InterlockedOr(word, (LONG)irq_mask);
    }
    if (vm->ops.notify)
        vm->ops.notify(vm->ops.user_data);
}

static int validate_req_ptr(uk_arena_t *a, uint64_t req_va)
{
    uint64_t base = (uint64_t)(uintptr_t)a->base;
    if (req_va < base + a->rw_start)
        return 0;
    uint64_t off = req_va - base;
    if (off > a->size || sizeof(struct uk_yield_req) > a->size - off)
        return 0;
    return 1;
}

UK_API uk_exit_t uk_resume(uk_vm_t *vm)
{
    uk_exit_t out = { UK_EXIT_ERROR, -1, 0 };
    if (!vm || !vm->arena)
        return out;

    LONG prev = InterlockedCompareExchange(&vm->state, UK_STATE_RUNNING, UK_STATE_IDLE);
    if (prev != UK_STATE_IDLE) {
        if (prev == UK_STATE_IN_CALLBACK || prev == UK_STATE_RUNNING) {
            out.kind = UK_EXIT_BUSY;
            out.exit_code = 0;
            return out;
        }
        if (prev == UK_STATE_HALTED) {
            out.kind = UK_EXIT_HALT;
            out.exit_code = vm->halt_code;
            return out;
        }
        return out;
    }

    uk_arena_t *a = vm->arena;
    uk_host_ops_t *ops = &vm->ops;
    int halted = 0;

    for (;;) {
        if (InterlockedCompareExchange(&vm->stop_requested, 0, 0) != 0) {
            out.kind = UK_EXIT_HALT;
            out.exit_code = 0;
            vm->halt_code = 0;
            halted = 1;
            break;
        }

        vm->cpu0.active_req = 0;
        uk_arch_enter(&vm->cpu0);

        if (!validate_req_ptr(a, vm->cpu0.active_req)) {
            out.kind = UK_EXIT_ERROR;
            out.exit_code = -14;
            halted = 1;
            break;
        }

        struct uk_yield_req *req = (struct uk_yield_req *)(uintptr_t)vm->cpu0.active_req;

        switch (req->kind) {
        case UK_YIELD_REGISTER: {
            uint64_t reg_gpa = req->basic.a0;
            if (reg_gpa >= a->rw_start && reg_gpa + sizeof(struct uk_kernel_reg) <= a->size) {
                const struct uk_kernel_reg *kr = (const struct uk_kernel_reg *)(a->base + reg_gpa);
                vm->host_irqs_gpa      = kr->host_irqs_gpa;
                vm->linux_banner_gpa   = kr->linux_banner_gpa;
                vm->prof_gpa           = kr->prof_gpa;
                vm->secondary_entry_va = kr->secondary_entry_va;
                req->basic.ret = 0;
                vm->cpu0.yield_ret = 0;
            } else {
                req->basic.ret = -14;
                vm->cpu0.yield_ret = -14;
            }
            continue;
        }

        case UK_YIELD_CLOCK_MONO: {
            uint64_t ns;
            if (ops->clock_monotonic) {
                InterlockedExchange(&vm->state, UK_STATE_IN_CALLBACK);
                ns = ops->clock_monotonic(ops->user_data);
                InterlockedExchange(&vm->state, UK_STATE_RUNNING);
            } else {
                ns = native_clock_monotonic_ns();
            }
            req->basic.ret = (int64_t)ns;
            vm->cpu0.yield_ret = (int64_t)ns;
            continue;
        }

        case UK_YIELD_CLOCK_REAL: {
            uint64_t ns;
            if (ops->clock_realtime) {
                InterlockedExchange(&vm->state, UK_STATE_IN_CALLBACK);
                ns = ops->clock_realtime(ops->user_data);
                InterlockedExchange(&vm->state, UK_STATE_RUNNING);
            } else {
                ns = native_clock_realtime_ns();
            }
            req->basic.ret = (int64_t)ns;
            vm->cpu0.yield_ret = (int64_t)ns;
            continue;
        }

        case UK_YIELD_RANDOM: {
            int32_t r;
            if (ops->random_get) {
                InterlockedExchange(&vm->state, UK_STATE_IN_CALLBACK);
                r = ops->random_get(ops->user_data, req->basic.a0, req->basic.a1);
                InterlockedExchange(&vm->state, UK_STATE_RUNNING);
            } else {
                r = native_random_get(a, req->basic.a0, req->basic.a1);
            }
            req->basic.ret = r;
            vm->cpu0.yield_ret = r;
            continue;
        }

        case UK_YIELD_CON_WRITE: {
            int64_t r = (int64_t)req->basic.a1;
            if (ops->console_write) {
                InterlockedExchange(&vm->state, UK_STATE_IN_CALLBACK);
                r = ops->console_write(ops->user_data, req->basic.a0, req->basic.a1);
                InterlockedExchange(&vm->state, UK_STATE_RUNNING);
            }
            req->basic.ret = r;
            vm->cpu0.yield_ret = r;
            continue;
        }

        case UK_YIELD_CON_READ: {
            int64_t r = 0;
            if (ops->console_read) {
                InterlockedExchange(&vm->state, UK_STATE_IN_CALLBACK);
                r = ops->console_read(ops->user_data, req->basic.a0, req->basic.a1);
                InterlockedExchange(&vm->state, UK_STATE_RUNNING);
            }
            req->basic.ret = r;
            vm->cpu0.yield_ret = r;
            continue;
        }

        case UK_YIELD_CON_SIZE: {
            uint32_t sz = (24U << 16) | 80U;
            if (ops->console_size) {
                InterlockedExchange(&vm->state, UK_STATE_IN_CALLBACK);
                sz = ops->console_size(ops->user_data);
                InterlockedExchange(&vm->state, UK_STATE_RUNNING);
            }
            req->basic.ret = (int64_t)sz;
            vm->cpu0.yield_ret = (int64_t)sz;
            continue;
        }

        case UK_YIELD_PANIC_MSG: {
            if (ops->panic_write) {
                InterlockedExchange(&vm->state, UK_STATE_IN_CALLBACK);
                ops->panic_write(ops->user_data, req->basic.a0, req->basic.a1);
                InterlockedExchange(&vm->state, UK_STATE_RUNNING);
            }
            req->basic.ret = 0;
            vm->cpu0.yield_ret = 0;
            continue;
        }

        case UK_YIELD_DEVICE: {
            int32_t rc = -19; /* -ENODEV */
            if (ops->device_call) {
                InterlockedExchange(&vm->state, UK_STATE_IN_CALLBACK);
                rc = ops->device_call(ops->user_data, &req->device);
                InterlockedExchange(&vm->state, UK_STATE_RUNNING);
            } else {
                req->device.result = -19;
            }
            vm->cpu0.yield_ret = (rc == 0) ? req->device.result : (int64_t)rc;
            continue;
        }

        case UK_YIELD_IDLE:
            out.kind       = UK_EXIT_IDLE;
            out.exit_code  = 0;
            out.timeout_ns = (int64_t)req->basic.a0;
            req->basic.ret = 0;
            vm->cpu0.yield_ret = 0;
            goto leave;

        case UK_YIELD_SLICE:
            out.kind       = UK_EXIT_YIELD;
            out.exit_code  = 0;
            out.timeout_ns = 0;
            req->basic.ret = 0;
            vm->cpu0.yield_ret = 0;
            goto leave;

        case UK_YIELD_HALT:
            out.kind       = UK_EXIT_HALT;
            out.exit_code  = (int32_t)req->basic.a0;
            out.timeout_ns = 0;
            vm->halt_code  = out.exit_code;
            halted = 1;
            goto leave;

        default:
            out.kind       = UK_EXIT_ERROR;
            out.exit_code  = -38; /* -ENOSYS */
            halted = 1;
            goto leave;
        }
    }

leave:
    if (InterlockedCompareExchange(&vm->destroy_deferred, 0, 0) != 0) {
        InterlockedExchange(&vm->state, UK_STATE_DESTROYING);
        vm_finalize_free(vm);
    } else {
        InterlockedExchange(&vm->state, halted ? UK_STATE_HALTED : UK_STATE_IDLE);
    }
    return out;
}
