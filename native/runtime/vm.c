/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _WIN32
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#ifdef __APPLE__
#include <os/os_sync_wait_on_address.h>
#else
#include <linux/futex.h>
#include <sys/random.h>
#include <sys/syscall.h>
#endif
#include <time.h>
#include <unistd.h>
#endif

#include "internal.h"

#ifdef _WIN32
#include <bcrypt.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UK_KW_IPI_STOP_BIT     (1U << 26)
#define UK_SEC_CON_MAX_BYTES   (512U * 1024U)
#define UK_SEC_PANIC_MAX_BYTES (64U * 1024U)

#ifdef _WIN32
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

static void uk_futex_wake_all(void *addr)
{
    WakeByAddressAll((PVOID)addr);
}

static void uk_futex_wait_ns(void *addr, uint32_t expected, uint64_t timeout_ns)
{
    DWORD ms = (DWORD)((timeout_ns + 999999ULL) / 1000000ULL);
    if (ms == 0)
        ms = 1;
    WaitOnAddress((volatile VOID *)addr, &expected, sizeof(uint32_t), ms);
}
#else
static uint64_t native_clock_monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t native_clock_realtime_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int32_t native_random_get(uk_arena_t *arena, uint64_t dst_gpa, uint64_t len)
{
    if (len == 0)
        return 0;
    if (dst_gpa < arena->rw_start || dst_gpa > arena->size || len > arena->size - dst_gpa)
        return -14; /* -EFAULT */
#ifdef __APPLE__
    arc4random_buf(arena->base + dst_gpa, (size_t)len);
#else
    uint64_t done = 0;
    while (done < len) {
        size_t chunk = (len - done > 0x10000000ULL) ? 0x10000000U : (size_t)(len - done);
        ssize_t n = getrandom(arena->base + dst_gpa + done, chunk, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -5; /* -EIO */
        }
        if (n == 0)
            return -5;
        done += (uint64_t)n;
    }
#endif
    return 0;
}

#ifdef __APPLE__
static void uk_futex_wake_all(void *addr)
{
    os_sync_wake_by_address_all(addr, sizeof(uint32_t), OS_SYNC_WAKE_BY_ADDRESS_NONE);
}

static void uk_futex_wait_ns(void *addr, uint32_t expected, uint64_t timeout_ns)
{
    os_sync_wait_on_address_with_timeout(addr, expected, sizeof(expected),
        OS_SYNC_WAIT_ON_ADDRESS_NONE, OS_CLOCK_MACH_ABSOLUTE_TIME, timeout_ns);
}
#else
static void uk_futex_wake_all(void *addr)
{
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

static void uk_futex_wait_ns(void *addr, uint32_t expected, uint64_t timeout_ns)
{
    struct timespec ts;
    ts.tv_sec  = (time_t)(timeout_ns / 1000000000ULL);
    ts.tv_nsec = (long)(timeout_ns % 1000000000ULL);
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAIT_PRIVATE, expected, &ts, NULL, 0);
}
#endif
#endif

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

static int validate_read_range(const uk_arena_t *a, uint64_t gpa, uint64_t len)
{
    return a && gpa >= 65536 && gpa <= a->size && len <= a->size - gpa;
}

static int validate_rw_range(const uk_arena_t *a, uint64_t gpa, uint64_t len)
{
    if (!a || gpa < a->rw_start || gpa > a->size || len > a->size - gpa)
        return 0;
    return 1;
}

static int validate_req_ptr(const uk_arena_t *a, uint64_t req_va)
{
    uint64_t base = (uint64_t)(uintptr_t)a->base;
    if (req_va < base + a->rw_start)
        return 0;
    uint64_t off = req_va - base;
    if (off > a->size || sizeof(struct uk_yield_req) > a->size - off)
        return 0;
    return 1;
}

/* Kick all secondary CPUs out of user loops and futex waits (non-blocking). */
static void vm_kick_secondaries(uk_vm_t *vm)
{
    uk_arena_t *a = vm->arena;
    if (!a)
        return;

    for (uint32_t i = 1; i < UK_MAX_CPUS; i++) {
        uk_vcpu_t *vc = &vm->vcpus[i];
        uint64_t gpa = vc->irq_word_gpa;
        if (gpa && validate_rw_range(a, gpa, sizeof(uint32_t))) {
            void *word = a->base + gpa;
            uk_a_or_u32(word, UK_KW_IPI_STOP_BIT);
            uk_futex_wake_all(word);
        }
        void *wa = uk_a_load_ptr(&vc->wait_addr);
        if (wa)
            uk_futex_wake_all(wa);
    }

    /* Also wake CPU 0 if it is blocked in futex wait */
    void *wa0 = uk_a_load_ptr(&vm->vcpus[0].wait_addr);
    if (wa0)
        uk_futex_wake_all(wa0);
    if (vm->host_irqs_gpa && validate_rw_range(a, vm->host_irqs_gpa, sizeof(uint32_t))) {
        uk_futex_wake_all(a->base + vm->host_irqs_gpa);
    }
}

/* Stop and join every secondary CPU thread (idempotent, must not be called from a secondary). */
static void vm_stop_secondaries(uk_vm_t *vm)
{
    uk_a_xchg_i32(&vm->stop_requested, 1);
    vm_kick_secondaries(vm);

    for (uint32_t i = 1; i < UK_MAX_CPUS; i++) {
        if (uk_a_xchg_i32(&vm->vcpus[i].thread_active, 0) != 0) {
            /* Re-kick in case a thread entered futex wait right before stop_requested */
            vm_kick_secondaries(vm);
#ifdef _WIN32
            HANDLE h = vm->vcpus[i].thread;
            vm->vcpus[i].thread = NULL;
            if (h) {
                WaitForSingleObject(h, INFINITE);
                CloseHandle(h);
            }
#else
            pthread_join(vm->vcpus[i].thread, NULL);
#endif
        }
    }
}

/* Append secondary CPU console/panic bytes into host staging buffer. */
static void sec_io_append(uk_vm_t *vm, uint8_t **bufp, size_t *lenp, size_t *capp,
                          size_t max_bytes, const uint8_t *src, size_t n)
{
    if (n == 0)
        return;
    uk_mutex_lock(&vm->sec_io_lock);
    size_t cur = *lenp;
    size_t avail = (cur < max_bytes) ? (max_bytes - cur) : 0;
    size_t take = (n < avail) ? n : avail;
    if (take > 0) {
        size_t need = cur + take;
        if (need > *capp) {
            size_t new_cap = (*capp == 0) ? 4096U : *capp;
            while (new_cap < need)
                new_cap *= 2U;
            if (new_cap > max_bytes)
                new_cap = max_bytes;
            uint8_t *nb = (uint8_t *)realloc(*bufp, new_cap);
            if (nb) {
                *bufp = nb;
                *capp = new_cap;
            } else {
                take = (*capp > cur) ? (*capp - cur) : 0;
            }
        }
        if (take > 0) {
            memcpy(*bufp + cur, src, take);
            *lenp = cur + take;
        }
    }
    uk_mutex_unlock(&vm->sec_io_lock);
}

/* Drain buffered secondary CPU console & panic output on CPU 0's Central Stack. */
static void vm_flush_sec_io(uk_vm_t *vm)
{
    uk_arena_t *a = vm->arena;
    uk_host_ops_t *ops = &vm->ops;
    if (!a || vm->host_stage_gpa == 0 || vm->host_stage_size == 0)
        return;
    if (!validate_rw_range(a, vm->host_stage_gpa, vm->host_stage_size))
        return;

    /* Flush console output first */
    if (ops->console_write) {
        for (;;) {
            size_t take = 0;
            uk_mutex_lock(&vm->sec_io_lock);
            if (vm->sec_con_len > 0) {
                take = vm->sec_con_len;
                if (take > (size_t)vm->host_stage_size)
                    take = (size_t)vm->host_stage_size;
                memcpy(a->base + vm->host_stage_gpa, vm->sec_con_buf, take);
                if (take < vm->sec_con_len) {
                    memmove(vm->sec_con_buf, vm->sec_con_buf + take, vm->sec_con_len - take);
                }
                vm->sec_con_len -= take;
            }
            uk_mutex_unlock(&vm->sec_io_lock);

            if (take == 0)
                break;
            uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
            ops->console_write(ops->user_data, vm->host_stage_gpa, (uint64_t)take);
            uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
        }
    }

    /* Flush panic output */
    if (ops->panic_write) {
        for (;;) {
            size_t take = 0;
            uk_mutex_lock(&vm->sec_io_lock);
            if (vm->sec_panic_len > 0) {
                take = vm->sec_panic_len;
                if (take > (size_t)vm->host_stage_size)
                    take = (size_t)vm->host_stage_size;
                memcpy(a->base + vm->host_stage_gpa, vm->sec_panic_buf, take);
                if (take < vm->sec_panic_len) {
                    memmove(vm->sec_panic_buf, vm->sec_panic_buf + take, vm->sec_panic_len - take);
                }
                vm->sec_panic_len -= take;
            }
            uk_mutex_unlock(&vm->sec_io_lock);

            if (take == 0)
                break;
            uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
            ops->panic_write(ops->user_data, vm->host_stage_gpa, (uint64_t)take);
            uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
        }
    }
}

static int64_t vm_handle_futex_wait(uk_vm_t *vm, uk_vcpu_t *vc, const struct uk_yield_req *req)
{
    uk_arena_t *a = vm->arena;
    uint64_t word_gpa = req->basic.a0;
    uint32_t expected = (uint32_t)req->basic.a1;
    int64_t  timeout_ns = (int64_t)req->basic.a2;

    if ((word_gpa & 3ULL) != 0 || !validate_rw_range(a, word_gpa, sizeof(uint32_t)))
        return -14; /* -EFAULT */
    if (timeout_ns == 0)
        return 0;

    void *addr = a->base + word_gpa;
    uk_a_xchg_ptr(&vc->wait_addr, addr);

    const uint64_t max_slice_ns = 50000000ULL; /* 50 ms */
    if (timeout_ns < 0) {
        while (uk_a_load_i32(&vm->stop_requested) == 0 &&
               uk_a_load_acq_u32(addr) == expected) {
            uk_futex_wait_ns(addr, expected, max_slice_ns);
        }
    } else if ((uint64_t)timeout_ns <= max_slice_ns) {
        if (uk_a_load_i32(&vm->stop_requested) == 0 &&
            uk_a_load_acq_u32(addr) == expected) {
            uk_futex_wait_ns(addr, expected, (uint64_t)timeout_ns);
        }
    } else {
        uint64_t deadline = native_clock_monotonic_ns() + (uint64_t)timeout_ns;
        while (uk_a_load_i32(&vm->stop_requested) == 0 &&
               uk_a_load_acq_u32(addr) == expected) {
            uint64_t now = native_clock_monotonic_ns();
            if (now >= deadline)
                break;
            uint64_t rem_ns = deadline - now;
            uint64_t slice = (rem_ns > max_slice_ns) ? max_slice_ns : rem_ns;
            uk_futex_wait_ns(addr, expected, slice);
        }
    }

    uk_a_xchg_ptr(&vc->wait_addr, NULL);
    return 0;
}

static int64_t vm_handle_futex_wake(uk_vm_t *vm, const struct uk_yield_req *req)
{
    uk_arena_t *a = vm->arena;
    uint64_t word_gpa = req->basic.a0;

    if ((word_gpa & 3ULL) != 0 || !validate_rw_range(a, word_gpa, sizeof(uint32_t)))
        return -14; /* -EFAULT */

    uk_futex_wake_all(a->base + word_gpa);
    if (word_gpa == vm->host_irqs_gpa && vm->ops.notify)
        vm->ops.notify(vm->ops.user_data);
    return 0;
}

static void sec_signal_halt(uk_vm_t *vm, int32_t code)
{
    int64_t state = (1LL << 32) | (int64_t)(uint32_t)code;
    uk_a_cas_i64(&vm->sec_halt_state, 0, state);
    uk_a_xchg_i32(&vm->stop_requested, 1);
    if (vm->host_irqs_gpa && validate_rw_range(vm->arena, vm->host_irqs_gpa, sizeof(uint32_t))) {
        void *w0 = vm->arena->base + vm->host_irqs_gpa;
        uk_a_or_u32(w0, UK_KW_IPI_STOP_BIT);
        uk_futex_wake_all(w0);
    }
    vm_kick_secondaries(vm);
    if (vm->ops.notify)
        vm->ops.notify(vm->ops.user_data);
}

static void secondary_cpu_run(uk_vcpu_t *vc)
{
    uk_vm_t *vm = vc->vm;
    uk_arena_t *a = vm->arena;

    for (;;) {
        if (uk_a_load_i32(&vm->stop_requested) != 0)
            break;

        vc->ctx.active_req = 0;
        uk_arch_enter(&vc->ctx);

        if (!validate_req_ptr(a, vc->ctx.active_req)) {
            sec_signal_halt(vm, 253);
            break;
        }

        struct uk_yield_req *req = (struct uk_yield_req *)(uintptr_t)vc->ctx.active_req;

        switch (req->kind) {
        case UK_YIELD_CLOCK_MONO: {
            uint64_t ns = native_clock_monotonic_ns();
            req->basic.ret = (int64_t)ns;
            vc->ctx.yield_ret = (int64_t)ns;
            continue;
        }

        case UK_YIELD_CLOCK_REAL: {
            uint64_t ns = native_clock_realtime_ns();
            req->basic.ret = (int64_t)ns;
            vc->ctx.yield_ret = (int64_t)ns;
            continue;
        }

        case UK_YIELD_RANDOM: {
            int32_t r = native_random_get(a, req->basic.a0, req->basic.a1);
            req->basic.ret = r;
            vc->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_CON_WRITE: {
            uint64_t gpa = req->basic.a0;
            uint64_t len = req->basic.a1;
            if (len > 0 && validate_rw_range(a, gpa, len)) {
                sec_io_append(vm, &vm->sec_con_buf, &vm->sec_con_len, &vm->sec_con_cap,
                              UK_SEC_CON_MAX_BYTES, a->base + gpa, (size_t)len);
                if (vm->ops.notify)
                    vm->ops.notify(vm->ops.user_data);
            }
            req->basic.ret = (int64_t)len;
            vc->ctx.yield_ret = (int64_t)len;
            continue;
        }

        case UK_YIELD_PANIC_MSG: {
            uint64_t gpa = req->basic.a0;
            uint64_t len = req->basic.a1;
            if (len > 0 && validate_rw_range(a, gpa, len)) {
                sec_io_append(vm, &vm->sec_panic_buf, &vm->sec_panic_len, &vm->sec_panic_cap,
                              UK_SEC_PANIC_MAX_BYTES, a->base + gpa, (size_t)len);
                if (vm->ops.notify)
                    vm->ops.notify(vm->ops.user_data);
            }
            req->basic.ret = 0;
            vc->ctx.yield_ret = 0;
            continue;
        }

        case UK_YIELD_SLICE:
            /* Secondary CPU runs on its own OS thread without a host event loop. */
            req->basic.ret = 0;
            vc->ctx.yield_ret = 0;
            continue;

        case UK_YIELD_FUTEX_WAIT: {
            int64_t r = vm_handle_futex_wait(vm, vc, req);
            req->basic.ret = r;
            vc->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_FUTEX_WAKE: {
            int64_t r = vm_handle_futex_wake(vm, req);
            req->basic.ret = r;
            vc->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_HALT:
            sec_signal_halt(vm, (int32_t)req->basic.a0);
            goto done;

        default:
            req->basic.ret = -38; /* -ENOSYS */
            vc->ctx.yield_ret = -38;
            continue;
        }
    }

done:
    uk_a_xchg_i32(&vc->running, 0);
}

#ifdef _WIN32
static DWORD WINAPI secondary_cpu_main(LPVOID param)
{
    secondary_cpu_run((uk_vcpu_t *)param);
    return 0;
}
#else
static void *secondary_cpu_main(void *param)
{
    secondary_cpu_run((uk_vcpu_t *)param);
    return NULL;
}
#endif

static int64_t vm_handle_cpu_start(uk_vm_t *vm, const struct uk_yield_req *req)
{
    uk_arena_t *a = vm->arena;
    uint64_t arg_gpa = req->basic.a0;
    if (!validate_rw_range(a, arg_gpa, sizeof(struct uk_cpu_start_arg)))
        return -14; /* -EFAULT */

    struct uk_cpu_start_arg arg;
    memcpy(&arg, a->base + arg_gpa, sizeof(arg));

    if (arg.cpu < 1U || arg.cpu >= vm->nr_cpus || arg.cpu >= UK_MAX_CPUS)
        return -22; /* -EINVAL */
    if (vm->secondary_entry_va == 0)
        return -38; /* -ENOSYS */
    if (!validate_rw_range(a, arg.vcpu_slot_gpa, sizeof(uint64_t)))
        return -14; /* -EFAULT */
    if (!validate_rw_range(a, arg.irq_word_gpa, sizeof(uint32_t)))
        return -14; /* -EFAULT */

    uint64_t base_va = (uint64_t)(uintptr_t)a->base;
    if (arg.stack_top_va < base_va + a->rw_start || arg.stack_top_va > base_va + a->size)
        return -14; /* -EFAULT */

    uk_vcpu_t *vc = &vm->vcpus[arg.cpu];
    if (uk_a_load_i32(&vc->thread_active) != 0)
        return -16; /* -EBUSY */

    memset(vc, 0, sizeof(*vc));
    vc->vm               = vm;
    vc->cpu_id           = arg.cpu;
    vc->irq_word_gpa     = arg.irq_word_gpa;
    vc->ctx.entry_va     = vm->secondary_entry_va;
    vc->ctx.boot_info_va = arg.idle_va;
    vc->ctx.kernel_sp    = arg.stack_top_va;
    vc->ctx.started      = 0;
    vc->running          = 1;

    /* Publish secondary vcpu pointer before launching thread */
    uint64_t vcpu_ptr = (uint64_t)(uintptr_t)&vc->ctx;
    memcpy(a->base + arg.vcpu_slot_gpa, &vcpu_ptr, sizeof(vcpu_ptr));

#ifdef _WIN32
    HANDLE h = CreateThread(NULL, 0, secondary_cpu_main, vc, 0, NULL);
    if (!h) {
        vc->running = 0;
        return -12; /* -ENOMEM */
    }
    vc->thread = h;
#else
    if (pthread_create(&vc->thread, NULL, secondary_cpu_main, vc) != 0) {
        vc->running = 0;
        return -12; /* -ENOMEM */
    }
#endif
    uk_a_xchg_i32(&vc->thread_active, 1);
    return 0;
}

static void vm_finalize_free(uk_vm_t *vm)
{
    vm_stop_secondaries(vm);
    uk_mutex_destroy(&vm->sec_io_lock);
    free(vm->sec_con_buf);
    free(vm->sec_panic_buf);
    vm->sec_con_buf = NULL;
    vm->sec_panic_buf = NULL;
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
    uint32_t nr_cpus = cfg->nr_cpus ? cfg->nr_cpus : 1U;
    if (nr_cpus > UK_MAX_CPUS) {
        uk_set_err(err_buf, err_cap, "nr_cpus=%u exceeds UK_MAX_CPUS=%u", nr_cpus, UK_MAX_CPUS);
        return NULL;
    }

    uk_veh_ensure_installed();

    uk_vm_t *vm = (uk_vm_t *)calloc(1, sizeof(*vm));
    if (!vm) {
        uk_set_err(err_buf, err_cap, "out of memory allocating uk_vm_t");
        return NULL;
    }

    uk_mutex_init(&vm->sec_io_lock);
    vm->nr_cpus = nr_cpus;
    vm->vcpus[0].vm = vm;
    vm->vcpus[0].cpu_id = 0;

    if (cfg->ops)
        vm->ops = *cfg->ops;

    uk_elf_loaded_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    if (uk_load_image(cfg, &vm->vcpus[0].ctx, &loaded, err_buf, err_cap) != 0) {
        uk_mutex_destroy(&vm->sec_io_lock);
        free(vm);
        return NULL;
    }

    vm->arena                 = loaded.arena;
    vm->image_flags           = loaded.image_info.flags;
    vm->vcpus[0].ctx.entry_va = loaded.entry_va;
    vm->vcpus[0].ctx.boot_info_va = loaded.boot_info_va;
    vm->vcpus[0].ctx.kernel_sp    = loaded.boot_stack_top_va;
    vm->vcpus[0].ctx.started      = 0;
    vm->state                 = UK_STATE_IDLE;
    return vm;
}

UK_API void uk_request_stop(uk_vm_t *vm)
{
    if (!vm)
        return;
    uk_a_xchg_i32(&vm->stop_requested, 1);
    vm_kick_secondaries(vm);
    if (vm->ops.notify)
        vm->ops.notify(vm->ops.user_data);
}

UK_API void uk_destroy(uk_vm_t *vm)
{
    if (!vm)
        return;
    uk_a_xchg_i32(&vm->stop_requested, 1);
    vm_kick_secondaries(vm);

    for (;;) {
        int32_t cur = uk_a_load_i32(&vm->state);
        if (cur == UK_STATE_IDLE || cur == UK_STATE_HALTED) {
            if (uk_a_cas_i32(&vm->state, cur, UK_STATE_DESTROYING) == cur) {
                vm_finalize_free(vm);
                return;
            }
            continue;
        }
        if (cur == UK_STATE_RUNNING || cur == UK_STATE_IN_CALLBACK) {
            /* Deferred until uk_resume() unwinds back to host */
            uk_a_xchg_i32(&vm->destroy_deferred, 1);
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
    if (!validate_read_range(vm->arena, vm->linux_banner_gpa, 1))
        return NULL;
    return (const char *)(vm->arena->base + vm->linux_banner_gpa);
}

UK_API void uk_raise_irq_mask(uk_vm_t *vm, uint32_t irq_mask)
{
    if (!vm || !vm->arena || irq_mask == 0)
        return;
    if (vm->host_irqs_gpa >= vm->arena->rw_start &&
        vm->host_irqs_gpa + sizeof(uint32_t) <= vm->arena->size) {
        void *word = vm->arena->base + vm->host_irqs_gpa;
        uk_a_or_u32(word, irq_mask);
        uk_futex_wake_all(word);
    }
    if (vm->ops.notify)
        vm->ops.notify(vm->ops.user_data);
}

UK_API uint16_t uk_atomic_load_u16(uk_vm_t *vm, uint64_t gpa)
{
    if (!vm || !vm->arena || (gpa & 1ULL) != 0 ||
        !validate_rw_range(vm->arena, gpa, sizeof(uint16_t)))
        return 0;
    return uk_a_load_acq_u16(vm->arena->base + gpa);
}

UK_API void uk_atomic_store_u16(uk_vm_t *vm, uint64_t gpa, uint16_t val)
{
    if (!vm || !vm->arena || (gpa & 1ULL) != 0 ||
        !validate_rw_range(vm->arena, gpa, sizeof(uint16_t)))
        return;
    uk_a_store_rel_u16(vm->arena->base + gpa, val);
}

UK_API uint32_t uk_atomic_load_u32(uk_vm_t *vm, uint64_t gpa)
{
    if (!vm || !vm->arena || (gpa & 3ULL) != 0 ||
        !validate_rw_range(vm->arena, gpa, sizeof(uint32_t)))
        return 0;
    return uk_a_load_acq_u32(vm->arena->base + gpa);
}

UK_API void uk_atomic_store_u32(uk_vm_t *vm, uint64_t gpa, uint32_t val)
{
    if (!vm || !vm->arena || (gpa & 3ULL) != 0 ||
        !validate_rw_range(vm->arena, gpa, sizeof(uint32_t)))
        return;
    uk_a_store_rel_u32(vm->arena->base + gpa, val);
}

UK_API uint32_t uk_atomic_and_u32(uk_vm_t *vm, uint64_t gpa, uint32_t mask)
{
    if (!vm || !vm->arena || (gpa & 3ULL) != 0 ||
        !validate_rw_range(vm->arena, gpa, sizeof(uint32_t)))
        return 0;
    return uk_a_and_u32(vm->arena->base + gpa, mask);
}

UK_API uk_exit_t uk_resume(uk_vm_t *vm)
{
    uk_exit_t out = { UK_EXIT_ERROR, -1, 0 };
    if (!vm || !vm->arena)
        return out;

    int32_t prev = uk_a_cas_i32(&vm->state, UK_STATE_IDLE, UK_STATE_RUNNING);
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
    uk_vcpu_t *cpu0 = &vm->vcpus[0];
    int halted = 0;
    int cpu0_halted = 0;

    vm_flush_sec_io(vm);

    for (;;) {
        int64_t sh = uk_a_load_i64(&vm->sec_halt_state);
        if (sh != 0) {
            vm_flush_sec_io(vm);
            out.kind = UK_EXIT_HALT;
            out.exit_code = (int32_t)(uint32_t)sh;
            vm->halt_code = out.exit_code;
            halted = 1;
            break;
        }
        if (uk_a_load_i32(&vm->stop_requested) != 0) {
            sh = uk_a_load_i64(&vm->sec_halt_state);
            if (sh != 0) {
                vm_flush_sec_io(vm);
                out.kind = UK_EXIT_HALT;
                out.exit_code = (int32_t)(uint32_t)sh;
            } else {
                out.kind = UK_EXIT_HALT;
                out.exit_code = 0;
            }
            vm->halt_code = out.exit_code;
            halted = 1;
            break;
        }

        cpu0->ctx.active_req = 0;
        uk_arch_enter(&cpu0->ctx);

        if (!validate_req_ptr(a, cpu0->ctx.active_req)) {
            out.kind = UK_EXIT_ERROR;
            out.exit_code = -14;
            halted = 1;
            break;
        }

        struct uk_yield_req *req = (struct uk_yield_req *)(uintptr_t)cpu0->ctx.active_req;

        switch (req->kind) {
        case UK_YIELD_REGISTER: {
            uint64_t reg_gpa = req->basic.a0;
            if (validate_rw_range(a, reg_gpa, sizeof(struct uk_kernel_reg))) {
                const struct uk_kernel_reg *kr = (const struct uk_kernel_reg *)(a->base + reg_gpa);
                vm->host_irqs_gpa      = kr->host_irqs_gpa;
                vm->linux_banner_gpa   = kr->linux_banner_gpa;
                vm->prof_gpa           = kr->prof_gpa;
                vm->secondary_entry_va = kr->secondary_entry_va;
                cpu0->irq_word_gpa     = kr->host_irqs_gpa;
                if (req->basic.a1 && req->basic.a2 &&
                    validate_rw_range(a, req->basic.a1, req->basic.a2)) {
                    vm->host_stage_gpa  = req->basic.a1;
                    vm->host_stage_size = req->basic.a2;
                }
                req->basic.ret = 0;
                cpu0->ctx.yield_ret = 0;
            } else {
                req->basic.ret = -14;
                cpu0->ctx.yield_ret = -14;
            }
            continue;
        }

        case UK_YIELD_CLOCK_MONO: {
            uint64_t ns;
            if (ops->clock_monotonic) {
                uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
                ns = ops->clock_monotonic(ops->user_data);
                uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
            } else {
                ns = native_clock_monotonic_ns();
            }
            req->basic.ret = (int64_t)ns;
            cpu0->ctx.yield_ret = (int64_t)ns;
            continue;
        }

        case UK_YIELD_CLOCK_REAL: {
            uint64_t ns;
            if (ops->clock_realtime) {
                uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
                ns = ops->clock_realtime(ops->user_data);
                uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
            } else {
                ns = native_clock_realtime_ns();
            }
            req->basic.ret = (int64_t)ns;
            cpu0->ctx.yield_ret = (int64_t)ns;
            continue;
        }

        case UK_YIELD_RANDOM: {
            if (!validate_rw_range(a, req->basic.a0, req->basic.a1)) {
                req->basic.ret = cpu0->ctx.yield_ret = -14;
                continue;
            }
            int32_t r;
            if (ops->random_get) {
                uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
                r = ops->random_get(ops->user_data, req->basic.a0, req->basic.a1);
                uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
            } else {
                r = native_random_get(a, req->basic.a0, req->basic.a1);
            }
            req->basic.ret = r;
            cpu0->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_CON_WRITE: {
            if (!validate_read_range(a, req->basic.a0, req->basic.a1)) {
                req->basic.ret = cpu0->ctx.yield_ret = -14;
                continue;
            }
            vm_flush_sec_io(vm);
            int64_t r = (int64_t)req->basic.a1;
            if (ops->console_write) {
                uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
                r = ops->console_write(ops->user_data, req->basic.a0, req->basic.a1);
                uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
            }
            req->basic.ret = r;
            cpu0->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_CON_READ: {
            if (!validate_rw_range(a, req->basic.a0, req->basic.a1)) {
                req->basic.ret = cpu0->ctx.yield_ret = -14;
                continue;
            }
            int64_t r = 0;
            if (ops->console_read) {
                uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
                r = ops->console_read(ops->user_data, req->basic.a0, req->basic.a1);
                uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
            }
            req->basic.ret = r;
            cpu0->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_CON_SIZE: {
            uint32_t sz = (24U << 16) | 80U;
            if (ops->console_size) {
                uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
                sz = ops->console_size(ops->user_data);
                uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
            }
            req->basic.ret = (int64_t)sz;
            cpu0->ctx.yield_ret = (int64_t)sz;
            continue;
        }

        case UK_YIELD_PANIC_MSG: {
            if (!validate_read_range(a, req->basic.a0, req->basic.a1)) {
                req->basic.ret = cpu0->ctx.yield_ret = -14;
                continue;
            }
            vm_flush_sec_io(vm);
            if (ops->panic_write) {
                uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
                ops->panic_write(ops->user_data, req->basic.a0, req->basic.a1);
                uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
            }
            req->basic.ret = 0;
            cpu0->ctx.yield_ret = 0;
            continue;
        }

        case UK_YIELD_DEVICE: {
            int32_t rc = -19; /* -ENODEV */
            if (ops->device_call) {
                uk_a_xchg_i32(&vm->state, UK_STATE_IN_CALLBACK);
                rc = ops->device_call(ops->user_data, &req->device);
                uk_a_xchg_i32(&vm->state, UK_STATE_RUNNING);
            } else {
                req->device.result = -19;
            }
            cpu0->ctx.yield_ret = (rc == 0) ? req->device.result : (int64_t)rc;
            continue;
        }

        case UK_YIELD_CPU_START: {
            int64_t r = vm_handle_cpu_start(vm, req);
            req->basic.ret = r;
            cpu0->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_FUTEX_WAIT: {
            int64_t r = vm_handle_futex_wait(vm, cpu0, req);
            req->basic.ret = r;
            cpu0->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_FUTEX_WAKE: {
            int64_t r = vm_handle_futex_wake(vm, req);
            req->basic.ret = r;
            cpu0->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_IDLE:
            vm_flush_sec_io(vm);
            /* Fast re-entry if a secondary CPU or host set an IRQ bit right before idle */
            if (vm->nr_cpus > 1U &&
                vm->host_irqs_gpa && validate_rw_range(a, vm->host_irqs_gpa, sizeof(uint32_t)) &&
                uk_a_load_acq_u32(a->base + vm->host_irqs_gpa) != 0) {
                req->basic.ret = 0;
                cpu0->ctx.yield_ret = 0;
                continue;
            }
            out.kind       = UK_EXIT_IDLE;
            out.exit_code  = 0;
            out.timeout_ns = (int64_t)req->basic.a0;
            req->basic.ret = 0;
            cpu0->ctx.yield_ret = 0;
            goto leave;

        case UK_YIELD_SLICE:
            vm_flush_sec_io(vm);
            out.kind       = UK_EXIT_YIELD;
            out.exit_code  = 0;
            out.timeout_ns = 0;
            req->basic.ret = 0;
            cpu0->ctx.yield_ret = 0;
            goto leave;

        case UK_YIELD_HALT:
            vm_flush_sec_io(vm);
            out.kind       = UK_EXIT_HALT;
            out.exit_code  = (int32_t)req->basic.a0;
            out.timeout_ns = 0;
            vm->halt_code  = out.exit_code;
            halted = 1;
            cpu0_halted = 1;
            goto leave;

        default:
            out.kind       = UK_EXIT_ERROR;
            out.exit_code  = -38; /* -ENOSYS */
            halted = 1;
            goto leave;
        }
    }

leave:
    if (halted) {
        vm_stop_secondaries(vm);
        vm_flush_sec_io(vm);
        if (!cpu0_halted) {
            int64_t sh = uk_a_load_i64(&vm->sec_halt_state);
            if (sh != 0) {
                out.kind = UK_EXIT_HALT;
                out.exit_code = (int32_t)(uint32_t)sh;
                vm->halt_code = out.exit_code;
            }
        }
    }
    if (uk_a_load_i32(&vm->destroy_deferred) != 0) {
        uk_a_xchg_i32(&vm->state, UK_STATE_DESTROYING);
        vm_finalize_free(vm);
    } else {
        uk_a_xchg_i32(&vm->state, halted ? UK_STATE_HALTED : UK_STATE_IDLE);
    }
    return out;
}

UK_API void uk_resume_out(uk_vm_t *vm, uk_exit_t *out)
{
    uk_exit_t res = uk_resume(vm);
    if (out)
        *out = res;
}
