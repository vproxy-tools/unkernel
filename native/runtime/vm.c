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
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/syscall.h>
#endif
#include <time.h>
#include <unistd.h>
#endif

#include "internal.h"
#ifdef UK_DPDK
#include "dpdk/vm.h"
#endif
#ifdef __linux__
#include "uk_native.h"
#endif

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

/* A driver can notify another VM, whose callback can stop the first. */
struct vm_notification {
    uk_vm_t *vm;
    struct vm_notification *prev;
};
static _Thread_local struct vm_notification *notifying;
static _Thread_local uk_vcpu_t *secondary;

#ifdef UK_DPDK
/* Single writer. Collect only on the vCPU thread and print after its
 * last exit, so tracing never introduces a callback or lock per burst. */
struct worker_trace {
    uint64_t yields, polls, clocks, devices, deferred, callbacks, ring_wakes;
    uint64_t waits, wakes, to_cpu0, woken_cpu0, max_poll_ns;
};
static _Thread_local struct worker_trace *trace;
#endif

static int notifying_here(uk_vm_t *vm)
{
    for (struct vm_notification *n = notifying; n; n = n->prev)
        if (n->vm == vm)
            return 1;
    return 0;
}

static void vm_notify(uk_vm_t *vm)
{
#ifdef UK_DPDK
    /* Worker log and halt records are consumed by CPU 0. Wake its C
     * waiters, including the native ring, without entering Go. */
    if (secondary && secondary->vm == vm && uk_dpdk_is_worker(secondary)) {
        if (trace)
            trace->deferred++;
        struct ukn_ring_ctrl *rc = uk_a_load_ptr((void * volatile *)&vm->native_ring_ctrl);
        if (rc && uk_a_load_acq_u32(&rc->vcpu_sleeping)) {
            if (trace)
                trace->ring_wakes++;
            ioctl(vm->native_ring_fd, UKN_WAKE_VCPU);
        }
        return;
    }
#endif
    if (vm->ops.notify && !notifying_here(vm)) {
        int tracked = vm->syscalls != NULL;
        if (tracked && !vm_begin_notify(vm))
            return;
        struct vm_notification frame = { vm, notifying };
        notifying = &frame;
#ifdef UK_DPDK
        if (trace)
            trace->callbacks++;
#endif
        vm->ops.notify(vm->ops.user_data);
        notifying = frame.prev;
        if (tracked)
            vm_end_notify(vm);
    }
}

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

static void uk_futex_wait_inf(void *addr, uint32_t expected)
{
    WaitOnAddress((volatile VOID *)addr, &expected, sizeof(uint32_t), 50);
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

static void uk_futex_wait_inf(void *addr, uint32_t expected)
{
    uk_futex_wait_ns(addr, expected, 50000000ULL);
}
#else
static void uk_futex_wake_all(void *addr)
{
    long n = syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
#ifdef UK_DPDK
    if (trace) {
        uk_vm_t *vm = secondary->vm;
        trace->wakes++;
        if (addr == vm->arena->base + uk_irq_word_offset(vm)) {
            trace->to_cpu0++;
            trace->woken_cpu0 += n > 0;
        }
    }
#else
    (void)n;
#endif
}

static void uk_futex_wait_ns(void *addr, uint32_t expected, uint64_t timeout_ns)
{
    struct timespec ts;
    ts.tv_sec  = (time_t)(timeout_ns / 1000000000ULL);
    ts.tv_nsec = (long)(timeout_ns % 1000000000ULL);
#ifdef UK_DPDK
    if (trace)
        trace->waits++;
#endif
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAIT_PRIVATE, expected, &ts, NULL, 0);
}

static void uk_futex_wait_inf(void *addr, uint32_t expected)
{
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAIT_PRIVATE, expected, NULL, NULL, 0);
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

int validate_rw_range(const uk_arena_t *a, uint64_t gpa, uint64_t len)
{
    if (!a || gpa < a->rw_start || gpa > a->size || len > a->size - gpa)
        return 0;
    return 1;
}

#ifdef UK_IOS
static void handle_report(uk_vm_t *vm, uk_vcpu_t *cpu, struct uk_yield_req *req)
{
    uk_arena_t *a = vm->arena;
    int ret = uk_report_free(a, req->basic.a0, req->basic.a1, (uint8_t *)req - a->base);
    if (uk_a_load_i32(&a->mapping_lost)) {
        uk_request_stop(vm);
        return;
    }
    req->basic.ret = cpu->ctx.yield_ret = ret;
}
#endif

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

    for (uint32_t i = 1; i < vm->nr_cpus; i++) {
        uk_vcpu_t *vc = &vm->vcpus[i];
        /* A concurrent CPU_START publishes the slot only after filling
         * its IRQ address and creating the thread. */
        if (!uk_a_load_i32(&vc->thread_active))
            continue;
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
    uint64_t irq = uk_irq_word_offset(vm);
    if (irq) {
        void *w0 = a->base + irq;
        uk_a_or_u32(w0, UK_KW_IPI_STOP_BIT);
        uk_futex_wake_all(w0);
    }
}

/* A secondary that inherited final release from its own callback only
 * enters here at thread exit, after leaving its last guest operation. */
static void vm_stop_secondaries(uk_vm_t *vm)
{
    uk_a_xchg_i32(&vm->stop_requested, 1);
    vm_kick_secondaries(vm);

    for (uint32_t i = 1; i < vm->nr_cpus; i++) {
        if (uk_a_load_i32(&vm->vcpus[i].thread_active)) {
            /* Re-kick in case a thread entered futex wait right before stop_requested */
            vm_kick_secondaries(vm);
#ifdef _WIN32
            HANDLE h = vm->vcpus[i].thread;
            vm->vcpus[i].thread = NULL;
            if (h) {
                if (secondary != &vm->vcpus[i])
                    WaitForSingleObject(h, INFINITE);
                CloseHandle(h);
            }
#else
            if (secondary == &vm->vcpus[i])
                pthread_detach(pthread_self());
            else
                pthread_join(vm->vcpus[i].thread, NULL);
#ifdef UK_IOS
            uk_a_dec_i32(&vm->arena->vcpus);
#endif
#endif
            uk_a_xchg_i32(&vm->vcpus[i].thread_active, 0);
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
    uk_a_xchg_i32(&vm->sec_io_pending, 1);
    uint64_t irq = uk_irq_word_offset(vm);
    if (irq && vm->arena)
        uk_futex_wake_all(vm->arena->base + irq);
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
    uk_a_xchg_i32(&vm->sec_io_pending, 0);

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
            ops->console_write(ops->user_data, vm->host_stage_gpa, (uint64_t)take);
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
            ops->panic_write(ops->user_data, vm->host_stage_gpa, (uint64_t)take);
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
    int is_irq_word = (word_gpa == uk_irq_word_offset(vm));
    uk_a_xchg_ptr(&vc->wait_addr, addr);
    if (is_irq_word)
        uk_a_inc_i32(&vm->irq_waiters);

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

    if (is_irq_word)
        uk_a_dec_i32(&vm->irq_waiters);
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
    if (word_gpa == uk_irq_word_offset(vm)) {
#ifdef __linux__
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        struct ukn_ring_ctrl *rc = uk_a_load_ptr((void * volatile *)&vm->native_ring_ctrl);
        if (rc && uk_a_load_acq_u32(&rc->vcpu_sleeping) != 0) {
#ifdef UK_DPDK
            if (trace)
                trace->ring_wakes++;
#endif
            ioctl(vm->native_ring_fd, UKN_WAKE_VCPU);
        }
#endif
        if (!(vm->cfg_flags & UK_CFG_FLAG_C_IDLE_WAIT))
            vm_notify(vm);
    }
    return 0;
}

static void sec_signal_halt(uk_vm_t *vm, int32_t code, int64_t status)
{
    int64_t state = (1LL << 32) | (int64_t)(uint32_t)code;
    if (status)
        uk_a_cas_i64(&vm->sec_halt_status, 0, status);
    uk_a_cas_i64(&vm->sec_halt_state, 0, state);
    uk_a_xchg_i32(&vm->stop_requested, 1);
    uint64_t irq = uk_irq_word_offset(vm);
    if (irq) {
        void *w0 = vm->arena->base + irq;
        uk_a_or_u32(w0, UK_KW_IPI_STOP_BIT);
#ifdef __linux__
        struct ukn_ring_ctrl *rc = uk_a_load_ptr((void * volatile *)&vm->native_ring_ctrl);
        if (rc)
            ioctl(vm->native_ring_fd, UKN_WAKE_VCPU);
#endif
        uk_futex_wake_all(w0);
    }
    vm_kick_secondaries(vm);
    vm_notify(vm);
}

static void secondary_cpu_run(uk_vcpu_t *vc)
{
    uk_vm_t *vm = vc->vm;
    uk_arena_t *a = vm->arena;

    secondary = vc;
#ifdef UK_DPDK
    struct worker_trace stats = {0};
    if (uk_dpdk_is_worker(vc))
        trace = &stats;
    if (vm->dpdk && uk_dpdk_enter(vc)) {
        sec_signal_halt(vm, 253, 0);
        goto done;
    }
#endif
    for (;;) {
        if (uk_a_load_i32(&vm->stop_requested) != 0)
            break;

        vc->ctx.active_req = 0;
        uk_arch_enter(&vc->ctx);

        if (!validate_req_ptr(a, vc->ctx.active_req)) {
            sec_signal_halt(vm, 253, 0);
            break;
        }

        struct uk_yield_req *req = (struct uk_yield_req *)(uintptr_t)vc->ctx.active_req;

#ifdef UK_DPDK
        if (trace) {
            stats.yields++;
            stats.devices += req->kind == UK_YIELD_DEVICE;
            stats.clocks += req->kind == UK_YIELD_CLOCK_MONO;
        }
#endif
        switch (req->kind) {
#ifdef UK_DPDK
        case UK_YIELD_DPDK: {
            uint64_t start = native_clock_monotonic_ns();
            req->basic.ret = vc->ctx.yield_ret = uk_dpdk_call(vc, req);
            uint64_t elapsed = native_clock_monotonic_ns() - start;
            if (elapsed > stats.max_poll_ns)
                stats.max_poll_ns = elapsed;
            stats.polls++;
            continue;
        }
#endif
#ifdef __linux__
        case UK_YIELD_NATIVE_EXEC:
        case UK_YIELD_NATIVE_SIGNAL:
        case UK_YIELD_NATIVE_RECV:
        case UK_YIELD_NATIVE_SEND:
        case UK_YIELD_NATIVE_CONFIG:
        case UK_YIELD_NATIVE_TRANSFER:
        case UK_YIELD_NATIVE_REPLY:
        case UK_YIELD_NATIVE_TAKE_FRAME:
        case UK_YIELD_NATIVE_REG_POOL:
        case UK_YIELD_NATIVE_REG_RING:
        case UK_YIELD_NATIVE_RING_WAKE:
        case UK_YIELD_NATIVE_PID_MAX:
        case UK_YIELD_NATIVE_STAGE_MMAP:
            req->basic.ret = vc->ctx.yield_ret = vm_native_call(vm, vc->cpu_id, req);
            continue;
#endif
        case UK_YIELD_BPF_CODE:
#ifdef UK_IOS
            req->basic.ret = vc->ctx.yield_ret = -1;
#else
            req->basic.ret = vc->ctx.yield_ret =
                uk_bpf_code(vm->bpf_pool, req->basic.a0, req->basic.a1, req->basic.a2);
#endif
            continue;
        case UK_YIELD_HOST_SOCKET:
        case UK_YIELD_HOST_FILE:
            vm_handle_syscall(vm, vc, req);
            continue;
#ifdef UK_IOS
        case UK_YIELD_REPORT_FREE:
            handle_report(vm, vc, req);
            continue;
#endif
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
                vm_notify(vm);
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
                vm_notify(vm);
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
            sec_signal_halt(vm, (int32_t)req->basic.a0,
                            req->basic.a2 ? ((1LL << 32) | (int64_t)(uint32_t)req->basic.a1) : 0);
            goto done;

        default:
            req->basic.ret = -38; /* -ENOSYS */
            vc->ctx.yield_ret = -38;
            continue;
        }
    }

done:
#ifdef UK_DPDK
    if (trace) {
        trace = NULL;
        fprintf(stderr, "DPDK worker=%u yields=%lu polls=%lu clocks=%lu devices=%lu "
                "deferred=%lu callbacks=%lu ring_wakes=%lu waits=%lu wakes=%lu "
                "to_cpu0=%lu woken_cpu0=%lu max_poll_ns=%lu\n",
                vc->cpu_id, stats.yields, stats.polls, stats.clocks, stats.devices,
                stats.deferred, stats.callbacks, stats.ring_wakes, stats.waits, stats.wakes,
                stats.to_cpu0, stats.woken_cpu0, stats.max_poll_ns);
    }
    if (vm->dpdk)
        uk_dpdk_leave(vc);
#endif
    uk_a_xchg_i32(&vc->running, 0);
    if (vc->release_on_exit)
        vm_release(vm);
    secondary = NULL;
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

    memset(&vc->ctx, 0, sizeof(vc->ctx));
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
#ifdef UK_IOS
    uk_a_inc_i32(&a->vcpus);
#endif
    uk_a_xchg_i32(&vc->thread_active, 1);
    return 0;
}

static void vm_finalize_free(uk_vm_t *vm)
{
    vm_close_notifications(vm);
    vm_stop_syscalls(vm);
    vm_stop_secondaries(vm);
#ifdef UK_DPDK
    vm->arena->dpdk = vm->dpdk != NULL;
    uk_dpdk_free(vm);
#endif
    vm_detach_syscalls(vm);
#ifndef UK_IOS
    uk_bpf_pool_destroy(vm->bpf_pool);
#endif
    vm_free_syscalls(vm);
#ifdef __linux__
    vm_native_free(vm);
#endif
    uk_mutex_destroy(&vm->sec_io_lock);
    free(vm->sec_con_buf);
    free(vm->sec_panic_buf);
    vm->sec_con_buf = NULL;
    vm->sec_panic_buf = NULL;
    uk_arena_t *a = vm->arena;
#ifdef UK_IOS
    uk_a_dec_i32(&a->vcpus);
#endif
    vm->arena = NULL;
    free(vm->vcpus);
    free(vm);
    uk_arena_unref(a);
}

void vm_release(uk_vm_t *vm)
{
    /* The resume owner can leave through IDLE concurrently with destroy.
     * A secondary returning from notify may then hold the last reference.
     * Never free its stack or join it in the middle of a guest operation. */
    if (secondary && secondary->vm == vm && !secondary->release_on_exit) {
        int32_t refs = uk_a_load_i32(&vm->refs);
        while (refs > 1) {
            int32_t prev = uk_a_cas_i32(&vm->refs, refs, refs - 1);
            if (prev == refs)
                return;
            refs = prev;
        }
        secondary->release_on_exit = 1;
        return;
    }
    if (uk_a_dec_i32(&vm->refs) == 0)
        vm_finalize_free(vm);
}

UK_API uk_vm_t *uk_create(const uk_config_t *cfg, char *err_buf, uint64_t err_cap)
{
    return uk_create_with_syscalls(cfg, NULL, err_buf, err_cap);
}

UK_API uk_vm_t *uk_create_with_syscalls(const uk_config_t *cfg, const uk_syscall_table_t *table,
                                        char *err_buf, uint64_t err_cap)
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
#ifndef __linux__
    if (cfg->flags & UK_CFG_HUGEPAGE_MASK) {
        uk_set_err(err_buf, err_cap, "guest RAM huge pages require a Linux host");
        return NULL;
    }
#endif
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
    vm->vcpus = (uk_vcpu_t *)calloc(nr_cpus, sizeof(*vm->vcpus));
    if (!vm->vcpus) {
        free(vm);
        uk_set_err(err_buf, err_cap, "out of memory allocating %u vcpus", nr_cpus);
        return NULL;
    }

    uk_mutex_init(&vm->sec_io_lock);
    vm->nr_cpus = nr_cpus;
    uk_config_t effective = *cfg;
    if (cfg->dpdk) {
#ifdef UK_DPDK
        if (uk_dpdk_prepare(vm, &effective, err_buf, err_cap))
            goto fail;
#else
        uk_set_err(err_buf, err_cap, "DPDK requires a Linux build with UK_DPDK=ON");
        goto fail;
#endif
    }
    if (table && vm_prepare_syscalls(vm, &effective, table, err_buf, err_cap) != 0)
        goto fail;
    vm->cfg_flags = effective.flags;
    vm->vcpus[0].vm = vm;
    vm->vcpus[0].cpu_id = 0;

    if (cfg->ops)
        vm->ops = *cfg->ops;

    uk_elf_loaded_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    if (uk_load_image(&effective, &vm->vcpus[0].ctx, &loaded, err_buf, err_cap) != 0)
        goto fail;

    vm->arena                 = loaded.arena;
#ifdef UK_IOS
    uk_a_inc_i32(&vm->arena->vcpus);
#else
    if (effective.flags & UK_CFG_FLAG_BPF_JIT) {
        struct uk_boot_info *boot = (struct uk_boot_info *)(uintptr_t)loaded.boot_info_va;
        vm->bpf_pool = uk_bpf_pool_create(vm->arena, boot->host_page_size);
        if (vm->bpf_pool)
            boot->flags |= UK_BOOT_FLAG_BPF_JIT;
    }
#endif
    vm->image_flags           = loaded.image_info.flags;
    vm->vcpus[0].ctx.entry_va = loaded.entry_va;
    vm->vcpus[0].ctx.boot_info_va = loaded.boot_info_va;
    vm->vcpus[0].ctx.kernel_sp    = loaded.boot_stack_top_va;
    vm->vcpus[0].ctx.started      = 0;
    vm->refs = 1;
    if (vm_attach_syscalls(vm, (struct uk_boot_info *)(uintptr_t)loaded.boot_info_va,
                           err_buf, err_cap) != 0) {
        vm_release(vm);
        return NULL;
    }
    vm->state                 = UK_STATE_IDLE;
    return vm;

fail:
#ifdef UK_DPDK
    uk_dpdk_free(vm);
#endif
    vm_free_syscalls(vm);
    uk_mutex_destroy(&vm->sec_io_lock);
    free(vm->vcpus);
    free(vm);
    return NULL;
}

UK_API void uk_request_stop(uk_vm_t *vm)
{
    if (!vm)
        return;
    uk_a_inc_i32(&vm->refs);
    if (!uk_a_xchg_i32(&vm->stop_requested, 1)) {
#ifdef __linux__
        vm_native_stop(vm);
#endif
        vm_stop_syscalls(vm);
        vm_kick_secondaries(vm);
        vm_notify(vm);
    }
    vm_release(vm);
}

UK_API void uk_destroy(uk_vm_t *vm)
{
    if (!vm)
        return;
    uk_a_xchg_i32(&vm->stop_requested, 1);
    vm_close_notifications(vm);
#ifdef __linux__
    vm_native_stop(vm);
    vm_native_join(vm);
#endif
    vm_stop_syscalls(vm);
    vm_kick_secondaries(vm);

    /* The resume owner stays RUNNING across callbacks. A single atomic
     * transition decides which side must join the vCPUs and release RAM. */
    int32_t prev = uk_a_xchg_i32(&vm->state, UK_STATE_DESTROYING);
    if (prev == UK_STATE_IDLE || prev == UK_STATE_HALTED) {
        if (secondary && secondary->vm == vm) {
            secondary->release_on_exit = 1;
            return;
        }
        if (vm->syscalls && !notifying_here(vm)) {
            vm_stop_secondaries(vm);
            vm_detach_syscalls(vm);
        }
        vm_release(vm);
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
    if (!out_handle)
        return NULL;
    *out_handle = NULL;
    if (!vm || !vm->arena || len == 0)
        return NULL;
    uk_arena_t *a = vm->arena;
    if (offset < a->rw_start || offset > a->size || len > a->size - offset)
        return NULL;
#ifdef UK_IOS
    struct uk_view *v = malloc(sizeof(*v));
    if (!v)
        return NULL;
    uk_arena_ref(a);
    uk_mutex_lock(&a->report_lock);
    *v = (struct uk_view){a, offset, offset + len, a->views};
    a->views = v;
    uk_mutex_unlock(&a->report_lock);
    *out_handle = v;
#else
    uk_arena_ref(a);
    *out_handle = a;
#endif
    return a->base + offset;
}

UK_API void uk_arena_release_handle(void *arena_handle)
{
#ifdef UK_IOS
    struct uk_view *v = arena_handle;
    if (!v)
        return;
    uk_arena_t *a = v->arena;
    uk_mutex_lock(&a->report_lock);
    struct uk_view **it = &a->views;
    while (*it != v)
        it = &(*it)->next;
    *it = v->next;
    uk_mutex_unlock(&a->report_lock);
    free(v);
    uk_arena_unref(a);
#else
    uk_arena_unref((uk_arena_t *)arena_handle);
#endif
}

UK_API uint64_t uk_irq_word_offset(uk_vm_t *vm)
{
    return vm ? (uint64_t)uk_a_load_i64(&vm->host_irqs_gpa) : 0;
}

UK_API const char *uk_linux_banner(uk_vm_t *vm)
{
    if (!vm || !vm->arena || vm->linux_banner_gpa == 0)
        return NULL;
    if (!validate_read_range(vm->arena, vm->linux_banner_gpa, 1))
        return NULL;
    return (const char *)(vm->arena->base + vm->linux_banner_gpa);
}

#ifdef __linux__
static inline void uk_cpu_relax(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    __asm__ __volatile__("yield" ::: "memory");
#else
    __asm__ __volatile__("" ::: "memory");
#endif
}

static uint32_t uk_vm_poll_max_ns(uk_vm_t *vm)
{
    if (!vm->vcpu_poll_init) {
        uint32_t val = 50000U;
        const char *env = getenv("UK_NATIVE_POLL_NS");
        if (env && env[0]) {
            unsigned long v = 0;
            const char *p = env;
            while (*p >= '0' && *p <= '9') {
                v = v * 10UL + (unsigned long)(*p - '0');
                if (v > 500000UL)
                    v = 500000UL;
                p++;
            }
            if (*p == '\0')
                val = (uint32_t)v;
        }
        vm->vcpu_poll_max_ns = val;
        vm->vcpu_poll_ns = 0;
        vm->vcpu_poll_init = 1;
    }
    return vm->vcpu_poll_max_ns;
}

static inline int uk_ring_vcpu_has_work(uk_vm_t *vm, void *word, struct ukn_ring_ctrl *rc)
{
    return uk_a_load_i32(&vm->stop_requested) != 0 ||
           uk_a_load_i64(&vm->sec_halt_state) != 0 ||
           uk_a_load_acq_u32(word) != 0 ||
           uk_a_load_acq_u32(&rc->sq_head) != uk_a_load_acq_u32(&rc->sq_tail) ||
           uk_a_load_i32(&vm->sec_io_pending) != 0;
}
#endif

UK_API void uk_raise_irq_mask(uk_vm_t *vm, uint32_t irq_mask)
{
    if (!vm || !vm->arena || irq_mask == 0)
        return;
    uint64_t irq = uk_irq_word_offset(vm);
    if (irq) {
        void *word = vm->arena->base + irq;
        uk_a_or_u32(word, irq_mask);
#ifdef __linux__
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        struct ukn_ring_ctrl *rc = uk_a_load_ptr((void * volatile *)&vm->native_ring_ctrl);
        if (rc && uk_a_load_acq_u32(&rc->vcpu_sleeping) != 0)
            ioctl(vm->native_ring_fd, UKN_WAKE_VCPU);
#endif
        if (uk_a_load_i32(&vm->irq_waiters) > 0)
            uk_futex_wake_all(word);
        if (vm->cfg_flags & UK_CFG_FLAG_C_IDLE_WAIT)
            return;
    }
    vm_notify(vm);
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
        if (prev == UK_STATE_RUNNING) {
            out.kind = UK_EXIT_BUSY;
            out.exit_code = 0;
            return out;
        }
        if (prev == UK_STATE_HALTED) {
            out.kind = UK_EXIT_HALT;
            out.exit_code = vm->halt_code;
            out.timeout_ns = vm->halt_status;
            return out;
        }
        return out;
    }

    uk_arena_t *a = vm->arena;
    uk_host_ops_t *ops = &vm->ops;
    uk_vcpu_t *cpu0 = &vm->vcpus[0];
    int halted = 0;
    int cpu0_halted = 0;
#ifdef UK_DPDK
    cpu_set_t original;
    int pinned = 0;
    if (vm->dpdk) {
        if (uk_dpdk_pin_control(vm, &original)) {
            halted = 1;
            goto leave;
        }
        pinned = 1;
    }
#endif

    vm_flush_sec_io(vm);

    for (;;) {
        int64_t sh = uk_a_load_i64(&vm->sec_halt_state);
        if (sh != 0) {
            vm_flush_sec_io(vm);
            out.kind = UK_EXIT_HALT;
            out.exit_code = (int32_t)(uint32_t)sh;
            out.timeout_ns = uk_a_load_i64(&vm->sec_halt_status);
            vm->halt_code = out.exit_code;
            vm->halt_status = out.timeout_ns;
            halted = 1;
            break;
        }
        if (uk_a_load_i32(&vm->stop_requested) != 0) {
            sh = uk_a_load_i64(&vm->sec_halt_state);
            if (sh != 0) {
                vm_flush_sec_io(vm);
                out.kind = UK_EXIT_HALT;
                out.exit_code = (int32_t)(uint32_t)sh;
                out.timeout_ns = uk_a_load_i64(&vm->sec_halt_status);
            } else {
                out.kind = UK_EXIT_HALT;
                out.exit_code = 0;
                out.timeout_ns = 0;
            }
            vm->halt_code = out.exit_code;
            vm->halt_status = out.timeout_ns;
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
#ifdef __linux__
        case UK_YIELD_NATIVE_EXEC:
        case UK_YIELD_NATIVE_SIGNAL:
        case UK_YIELD_NATIVE_RECV:
        case UK_YIELD_NATIVE_SEND:
        case UK_YIELD_NATIVE_CONFIG:
        case UK_YIELD_NATIVE_TRANSFER:
        case UK_YIELD_NATIVE_REPLY:
        case UK_YIELD_NATIVE_TAKE_FRAME:
        case UK_YIELD_NATIVE_REG_POOL:
        case UK_YIELD_NATIVE_REG_RING:
        case UK_YIELD_NATIVE_RING_WAKE:
        case UK_YIELD_NATIVE_PID_MAX:
        case UK_YIELD_NATIVE_STAGE_MMAP:
            req->basic.ret = cpu0->ctx.yield_ret = vm_native_call(vm, 0, req);
            continue;
#endif
        case UK_YIELD_HOST_SOCKET:
        case UK_YIELD_HOST_FILE:
            vm_handle_syscall(vm, cpu0, req);
            continue;
        case UK_YIELD_REGISTER: {
            uint64_t reg_gpa = req->basic.a0;
            if (validate_rw_range(a, reg_gpa, sizeof(struct uk_kernel_reg))) {
                struct uk_kernel_reg kr;
                memcpy(&kr, a->base + reg_gpa, sizeof(kr));
                if ((kr.host_irqs_gpa & 3) || !validate_rw_range(a, kr.host_irqs_gpa, 4) ||
                    uk_irq_word_offset(vm)) {
                    req->basic.ret = cpu0->ctx.yield_ret = -14;
                    continue;
                }
                vm->linux_banner_gpa   = kr.linux_banner_gpa;
                vm->prof_gpa           = kr.prof_gpa;
                vm->secondary_entry_va = kr.secondary_entry_va;
                cpu0->irq_word_gpa     = kr.host_irqs_gpa;
                if (req->basic.a1 && req->basic.a2 &&
                    validate_rw_range(a, req->basic.a1, req->basic.a2)) {
                    vm->host_stage_gpa  = req->basic.a1;
                    vm->host_stage_size = req->basic.a2;
                }
                uk_a_cas_i64(&vm->host_irqs_gpa, 0, (int64_t)kr.host_irqs_gpa);
                req->basic.ret = 0;
                cpu0->ctx.yield_ret = 0;
            } else {
                req->basic.ret = -14;
                cpu0->ctx.yield_ret = -14;
            }
            continue;
        }

        case UK_YIELD_BPF_CODE:
#ifdef UK_IOS
            req->basic.ret = cpu0->ctx.yield_ret = -1;
#else
            req->basic.ret = cpu0->ctx.yield_ret =
                uk_bpf_code(vm->bpf_pool, req->basic.a0, req->basic.a1, req->basic.a2);
#endif
            continue;
#ifdef UK_IOS
        case UK_YIELD_REPORT_FREE:
            handle_report(vm, cpu0, req);
            continue;
#endif
        case UK_YIELD_CLOCK_MONO: {
            uint64_t ns;
            if (ops->clock_monotonic) {
                ns = ops->clock_monotonic(ops->user_data);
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
                ns = ops->clock_realtime(ops->user_data);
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
                r = ops->random_get(ops->user_data, req->basic.a0, req->basic.a1);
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
                r = ops->console_write(ops->user_data, req->basic.a0, req->basic.a1);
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
                r = ops->console_read(ops->user_data, req->basic.a0, req->basic.a1);
            }
            req->basic.ret = r;
            cpu0->ctx.yield_ret = r;
            continue;
        }

        case UK_YIELD_CON_SIZE: {
            uint32_t sz = (24U << 16) | 80U;
            if (ops->console_size) {
                sz = ops->console_size(ops->user_data);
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
                ops->panic_write(ops->user_data, req->basic.a0, req->basic.a1);
            }
            req->basic.ret = 0;
            cpu0->ctx.yield_ret = 0;
            continue;
        }

        case UK_YIELD_DEVICE: {
            int32_t rc = -19; /* -ENODEV */
            if (ops->device_call) {
                rc = ops->device_call(ops->user_data, &req->device);
            } else {
                req->device.result = -19;
            }
            cpu0->ctx.yield_ret = (rc == 0) ? req->device.result : (int64_t)rc;
            continue;
        }

#ifdef UK_DPDK
        case UK_YIELD_DPDK:
            req->basic.ret = cpu0->ctx.yield_ret = uk_dpdk_call(cpu0, req);
            continue;
#endif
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

        case UK_YIELD_IDLE: {
            vm_flush_sec_io(vm);
            /* Fast re-entry if a secondary CPU or host set an IRQ bit right before idle */
            uint64_t irq = uk_irq_word_offset(vm);
            int64_t timeout = (int64_t)req->basic.a0;
            if (irq && uk_a_load_acq_u32(a->base + irq) != 0) {
                req->basic.ret = 0;
                cpu0->ctx.yield_ret = 0;
                continue;
            }
            if ((vm->cfg_flags & UK_CFG_FLAG_C_IDLE_WAIT) && irq) {
                if (timeout == 0) {
                    req->basic.ret = 0;
                    cpu0->ctx.yield_ret = 0;
                    continue;
                }
                void *word = a->base + irq;
#ifdef __linux__
                struct ukn_ring_ctrl *rc = uk_a_load_ptr((void * volatile *)&vm->native_ring_ctrl);
                if (rc) {
                    if (uk_a_load_acq_u32(&rc->sq_head) != uk_a_load_acq_u32(&rc->sq_tail)) {
                        uk_a_or_u32(word, 1U << UKN_IRQ);
                        req->basic.ret = 0;
                        cpu0->ctx.yield_ret = 0;
                        continue;
                    }
                    uint32_t max_poll = uk_vm_poll_max_ns(vm);
                    uint32_t cur_poll = vm->vcpu_poll_ns;
                    int poll_hit = 0;
                    if (max_poll && cur_poll) {
                        uint64_t limit = cur_poll;
                        if (timeout > 0 && (uint64_t)timeout < limit)
                            limit = (uint64_t)timeout;
                        uint64_t deadline = native_clock_monotonic_ns() + limit;
                        unsigned int iter = 0;
                        for (;;) {
                            if (uk_ring_vcpu_has_work(vm, word, rc)) {
                                poll_hit = 1;
                                break;
                            }
                            if ((++iter & 31U) == 0 && native_clock_monotonic_ns() >= deadline)
                                break;
                            uk_cpu_relax();
                        }
                    }
                    if (poll_hit) {
                        if (cur_poll < max_poll) {
                            uint32_t next = cur_poll * 2U;
                            vm->vcpu_poll_ns = (next > max_poll) ? max_poll : next;
                        }
                        if (uk_a_load_acq_u32(&rc->sq_head) != uk_a_load_acq_u32(&rc->sq_tail))
                            uk_a_or_u32(word, 1U << UKN_IRQ);
                        vm_flush_sec_io(vm);
                        req->basic.ret = 0;
                        cpu0->ctx.yield_ret = 0;
                        continue;
                    }
                    uint64_t block_start = max_poll ? native_clock_monotonic_ns() : 0;
                    __atomic_store_n(&rc->vcpu_sleeping, 1U, __ATOMIC_SEQ_CST);
                    __atomic_thread_fence(__ATOMIC_SEQ_CST);
                    if (timeout < 0) {
                        while (uk_a_load_i32(&vm->stop_requested) == 0 &&
                               uk_a_load_i64(&vm->sec_halt_state) == 0 &&
                               uk_a_load_acq_u32(word) == 0 &&
                               uk_a_load_acq_u32(&rc->sq_head) == uk_a_load_acq_u32(&rc->sq_tail)) {
                            if (uk_a_load_i32(&vm->sec_io_pending) != 0) {
                                vm_flush_sec_io(vm);
                                continue;
                            }
                            struct ukn_ring_wait rw = {
                                .timeout_ns = (vm->nr_cpus > 1) ? 50000000LL : -1LL,
                            };
                            ioctl(vm->native_ring_fd, UKN_RING_WAIT, &rw);
                            if (rw.out_flags & UKN_RWAIT_STOPPED)
                                break;
                        }
                    } else {
                        int64_t wait_ns = timeout;
                        if (vm->nr_cpus > 1 && wait_ns > 50000000LL)
                            wait_ns = 50000000LL;
                        if (uk_a_load_i32(&vm->stop_requested) == 0 &&
                            uk_a_load_i64(&vm->sec_halt_state) == 0 &&
                            uk_a_load_acq_u32(word) == 0 &&
                            uk_a_load_acq_u32(&rc->sq_head) == uk_a_load_acq_u32(&rc->sq_tail) &&
                            uk_a_load_i32(&vm->sec_io_pending) == 0) {
                            struct ukn_ring_wait rw = { .timeout_ns = wait_ns };
                            ioctl(vm->native_ring_fd, UKN_RING_WAIT, &rw);
                        }
                    }
                    __atomic_store_n(&rc->vcpu_sleeping, 0U, __ATOMIC_RELEASE);
                    if (max_poll) {
                        uint64_t block_ns = native_clock_monotonic_ns() - block_start;
                        if (block_ns < max_poll) {
                            uint32_t next = cur_poll ? (cur_poll * 2U) : 10000U;
                            vm->vcpu_poll_ns = (next > max_poll) ? max_poll : next;
                        } else {
                            vm->vcpu_poll_ns = 0;
                        }
                    }
                    if (uk_a_load_acq_u32(&rc->sq_head) != uk_a_load_acq_u32(&rc->sq_tail))
                        uk_a_or_u32(word, 1U << UKN_IRQ);
                    vm_flush_sec_io(vm);
                    req->basic.ret = 0;
                    cpu0->ctx.yield_ret = 0;
                    continue;
                }
#endif
                uk_a_inc_i32(&vm->irq_waiters);
                if (timeout < 0) {
                    while (uk_a_load_i32(&vm->stop_requested) == 0 &&
                           uk_a_load_i64(&vm->sec_halt_state) == 0 &&
                           uk_a_load_acq_u32(word) == 0) {
                        if (uk_a_load_i32(&vm->sec_io_pending) != 0) {
                            vm_flush_sec_io(vm);
                            continue;
                        }
                        if (vm->nr_cpus > 1)
                            uk_futex_wait_ns(word, 0, 50000000ULL);
                        else
                            uk_futex_wait_inf(word, 0);
                    }
                } else {
                    uint64_t wait_ns = (uint64_t)timeout;
                    if (vm->nr_cpus > 1 && wait_ns > 50000000ULL)
                        wait_ns = 50000000ULL;
                    if (uk_a_load_i32(&vm->stop_requested) == 0 &&
                        uk_a_load_i64(&vm->sec_halt_state) == 0 &&
                        uk_a_load_acq_u32(word) == 0 &&
                        uk_a_load_i32(&vm->sec_io_pending) == 0) {
                        uk_futex_wait_ns(word, 0, wait_ns);
                    }
                }
                uk_a_dec_i32(&vm->irq_waiters);
                vm_flush_sec_io(vm);
                req->basic.ret = 0;
                cpu0->ctx.yield_ret = 0;
                continue;
            }
            out.kind       = UK_EXIT_IDLE;
            out.exit_code  = 0;
            out.timeout_ns = timeout;
            req->basic.ret = 0;
            cpu0->ctx.yield_ret = 0;
            goto leave;
        }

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
            out.kind        = UK_EXIT_HALT;
            out.exit_code   = (int32_t)req->basic.a0;
            out.timeout_ns  = req->basic.a2 ? ((1LL << 32) | (int64_t)(uint32_t)req->basic.a1) : 0;
            vm->halt_code   = out.exit_code;
            vm->halt_status = out.timeout_ns;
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
#ifdef UK_IOS
    if (uk_a_load_i32(&a->mapping_lost)) {
        halted = cpu0_halted = 1;
        out.kind = UK_EXIT_ERROR;
        out.exit_code = -14;
    }
#endif
    if (halted) {
        vm_close_notifications(vm);
#ifdef __linux__
        vm_native_stop(vm);
#endif
        vm_stop_syscalls(vm);
        vm_stop_secondaries(vm);
        vm_flush_sec_io(vm);
        vm_detach_syscalls(vm);
        if (!cpu0_halted) {
            int64_t sh = uk_a_load_i64(&vm->sec_halt_state);
            if (sh != 0) {
                out.kind = UK_EXIT_HALT;
                out.exit_code = (int32_t)(uint32_t)sh;
                out.timeout_ns = uk_a_load_i64(&vm->sec_halt_status);
                vm->halt_code = out.exit_code;
                vm->halt_status = out.timeout_ns;
            }
        }
    }
#ifdef UK_DPDK
    if (pinned && sched_setaffinity(0, sizeof(original), &original))
        out.kind = UK_EXIT_ERROR;
#endif
    if (uk_a_cas_i32(&vm->state, UK_STATE_RUNNING,
                     halted ? UK_STATE_HALTED : UK_STATE_IDLE) == UK_STATE_DESTROYING)
        vm_release(vm);
    return out;
}

UK_API void uk_resume_out(uk_vm_t *vm, uk_exit_t *out)
{
    uk_exit_t res = uk_resume(vm);
    if (out)
        *out = res;
}
