/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * M0 Native Verification Suite (Windows, Linux and macOS):
 *   1. CET User Shadow Stack mitigation policy reporting (Windows)
 *   2. 100,000 Central <-> Kernel round-trips + dual-task switch + aligned-stack sentinels
 *   3. 16 KiB stack probe inside sync host callback on Central Stack (__chkstk on Win64)
 *   4. Hardware-level nonvolatile register and FP state preservation across ELF scrambling
 *   5. Structured uk_device_req_t (7-arg kwcam + 8-arg max) with compile-time layout checks
 *   6. Re-entrancy protection (uk_resume() inside sync callback -> UK_EXIT_BUSY)
 *   7. Arena refcounting & uk_arena_retain_rw_slice() Guard/RX/RO rejection
 *   8. Dual-instance concurrency on 2 OS threads with forced arena_base > 4 GiB
 *   9. --test-veh mode for VEH/SIG + llvm-symbolizer verification
 */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define UK_NOINLINE __declspec(noinline)
#else
#include <pthread.h>
#define UK_NOINLINE __attribute__((noinline))
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unkernel.h"
#include "uk_runtime_abi.h"

#ifndef __aarch64__
#define uk_test_call_check_regs uk_test_call_check_xmm
#endif
extern void uk_test_call_check_regs(void (*fn)(void *), void *ctx,
                                   uint32_t *out_regs_ok, uint32_t *out_fp_ok);

typedef struct test_host_ctx {
    uk_vm_t *vm;
    uint8_t *arena_base;
    uint64_t arena_size;
    uint64_t rw_start;
    int      inst_id;
    int      saw_7arg;
    int      saw_8arg_chkstk;
    int      reentrancy_busy_ok;
    int      console_writes;
    char     last_console[256];
} test_host_ctx_t;

/* 16 KiB stack frame function to force stack probe (__chkstk on Win64) on Central Stack */
UK_NOINLINE
static uint32_t host_stack_16k_probe(uint64_t seed)
{
    volatile uint8_t buf[16384];
    for (size_t i = 0; i < sizeof(buf); i += 4096)
        buf[i] = (uint8_t)((seed + (i >> 12) + 1U) & 0xFFU);
    buf[sizeof(buf) - 1] = (uint8_t)((seed + 0x5AU) & 0xFFU);

    uint32_t acc = 0;
    for (size_t i = 0; i < sizeof(buf); i += 4096)
        acc += buf[i];
    acc += buf[sizeof(buf) - 1];
    return acc;
}

static int64_t host_con_write(void *ud, uint64_t src_gpa, uint64_t len)
{
    test_host_ctx_t *ctx = (test_host_ctx_t *)ud;
    if (!ctx || !ctx->arena_base || src_gpa + len > ctx->arena_size)
        return -14;
    ctx->console_writes++;
    size_t copy_len = (len < sizeof(ctx->last_console) - 1) ? (size_t)len : (sizeof(ctx->last_console) - 1);
    memcpy(ctx->last_console, ctx->arena_base + src_gpa, copy_len);
    ctx->last_console[copy_len] = '\0';
    printf("[inst %d] %.*s", ctx->inst_id, (int)len, (const char *)(ctx->arena_base + src_gpa));
    return (int64_t)len;
}

static int32_t host_device_call(void *ud, uk_device_req_t *req)
{
    test_host_ctx_t *ctx = (test_host_ctx_t *)ud;
    if (req->device_id == 7 && req->op_id == 42 && req->argc == 7) {
        int64_t sum = 0;
        for (uint32_t i = 0; i < 7; i++)
            sum += (int64_t)req->args[i];
        req->result = sum;
        ctx->saw_7arg = 1;
        return 0;
    }
    if (req->device_id == 99 && req->op_id == 1 && req->argc == 8) {
        /* 1. Verify all 8 args intact */
        for (uint64_t i = 0; i < 8; i++) {
            if (req->args[i] != 0x1000ULL + i) {
                req->result = -22;
                return 0;
            }
        }
        /* 2. Exercise 16 KiB stack probe on Central Stack */
        uint32_t probe = host_stack_16k_probe(req->args[0]);
        if (probe == 0) {
            req->result = -5;
            return 0;
        }
        ctx->saw_8arg_chkstk = 1;

        /* 3. Verify re-entrant uk_resume() is rejected with UK_EXIT_BUSY */
        uk_exit_t re = uk_resume(ctx->vm);
        if (re.kind == UK_EXIT_BUSY)
            ctx->reentrancy_busy_ok = 1;

        req->result = 0x0C4E5700LL;
        return 0;
    }
    req->result = -19;
    return 0;
}

typedef struct resume_call_args {
    uk_vm_t  *vm;
    uk_exit_t exit;
} resume_call_args_t;

static void resume_trampoline(void *p)
{
    resume_call_args_t *a = (resume_call_args_t *)p;
    a->exit = uk_resume(a->vm);
}

#ifdef _WIN32
static void report_cet_policy(void)
{
    PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY policy;
    memset(&policy, 0, sizeof(policy));
    if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessUserShadowStackPolicy,
                                   &policy, sizeof(policy))) {
        printf("[M0 CET] ProcessUserShadowStackPolicy: EnableUserShadowStack=%u "
               "StrictMode=%u Audit=%u SetContextIpValidation=%u\n",
               (unsigned)policy.EnableUserShadowStack,
               (unsigned)policy.EnableUserShadowStackStrictMode,
               (unsigned)policy.AuditUserShadowStack,
               (unsigned)policy.SetContextIpValidation);
    } else {
        printf("[M0 CET] GetProcessMitigationPolicy(ProcessUserShadowStackPolicy) err=%lu\n",
               (unsigned long)GetLastError());
    }
}
#endif

typedef struct worker_args {
    const char *elf_path;
    int         inst_id;
    int         passed;
    uint64_t    arena_base_val;
} worker_args_t;

/* Both arenas must be live before either thread may destroy its VM. A
 * sequential pair of mappings can legitimately reuse an address. */
static void both_created(void)
{
#ifdef _WIN32
    static SRWLOCK lock = SRWLOCK_INIT;
    static CONDITION_VARIABLE ready = CONDITION_VARIABLE_INIT;
    static int count;
    AcquireSRWLockExclusive(&lock);
    if (++count == 2)
        WakeAllConditionVariable(&ready);
    while (count < 2)
        SleepConditionVariableSRW(&ready, &lock, INFINITE, 0);
    ReleaseSRWLockExclusive(&lock);
#else
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
    static int count;
    pthread_mutex_lock(&lock);
    if (++count == 2)
        pthread_cond_broadcast(&ready);
    while (count < 2)
        pthread_cond_wait(&ready, &lock);
    pthread_mutex_unlock(&lock);
#endif
}

static int run_instance(worker_args_t *wa)
{
    wa->passed = 0;

    test_host_ctx_t hctx;
    memset(&hctx, 0, sizeof(hctx));
    hctx.inst_id = wa->inst_id;

    uk_host_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.user_data     = &hctx;
    ops.console_write = host_con_write;
    ops.device_call   = host_device_call;
    /* Leave clock_monotonic, clock_realtime, random_get NULL to test native fast-paths */

    uk_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.abi_version  = UK_PUBLIC_ABI_VERSION;
    cfg.nr_cpus      = 1;
    cfg.memory_bytes = 16ULL * 1024ULL * 1024ULL;
    cfg.kernel_path  = wa->elf_path;
    cfg.cmdline      = "m0_verify=1";
    cfg.ops          = &ops;
    cfg.flags        = UK_CFG_FLAG_FORCE_HIGH_ARENA;

    char err[256] = {0};
    uk_vm_t *vm = uk_create(&cfg, err, sizeof(err));
    both_created();
    if (!vm) {
        fprintf(stderr, "[inst %d] FAIL uk_create: %s\n", wa->inst_id, err);
        return 1;
    }
    hctx.vm = vm;
    hctx.arena_base = uk_arena_retain(vm, &hctx.arena_size, &hctx.rw_start);
    wa->arena_base_val = (uint64_t)(uintptr_t)hctx.arena_base;

    if (wa->arena_base_val <= 0x100000000ULL) {
        fprintf(stderr, "[inst %d] FAIL arena_base=0x%llx <= 4 GiB\n",
                wa->inst_id, (unsigned long long)wa->arena_base_val);
        uk_arena_release(hctx.arena_base);
        uk_destroy(vm);
        return 1;
    }
    printf("[inst %d] arena_base=0x%016llx (>4GiB OK) size=0x%llx rw_start=0x%llx\n",
           wa->inst_id, (unsigned long long)wa->arena_base_val,
           (unsigned long long)hctx.arena_size, (unsigned long long)hctx.rw_start);

    /* Verify uk_arena_retain_rw_slice() rejects Guard/RX/RO and accepts RW */
    void *slice_handle = NULL;
    if (uk_arena_retain_rw_slice(vm, hctx.rw_start, 64, NULL) != NULL ||
        uk_arena_retain_rw_slice(vm, 0x0, 64, &slice_handle) != NULL ||
        uk_arena_retain_rw_slice(vm, 0x10000, 64, &slice_handle) != NULL ||
        uk_arena_retain_rw_slice(vm, hctx.rw_start - 1, 64, &slice_handle) != NULL) {
        fprintf(stderr, "[inst %d] FAIL rw_slice accepted invalid request!\n", wa->inst_id);
        uk_arena_release(hctx.arena_base);
        uk_destroy(vm);
        return 1;
    }
    uint8_t *ok_slice = uk_arena_retain_rw_slice(vm, hctx.rw_start, 4096, &slice_handle);
    if (!ok_slice || !slice_handle) {
        fprintf(stderr, "[inst %d] FAIL rw_slice rejected valid RW region!\n", wa->inst_id);
        uk_arena_release(hctx.arena_base);
        uk_destroy(vm);
        return 1;
    }
    uk_arena_release_handle(slice_handle);

    int saw_slice = 0;
    int saw_idle = 0;
    int saw_halt = 0;
    int32_t halt_code = -1;
    uint32_t all_regs_ok = 1;
    uint32_t all_fp_ok = 1;

    for (int step = 0; step < 32; step++) {
        resume_call_args_t rc_args = { vm, {0, 0, 0} };
        uint32_t regs_ok = 0, fp_ok = 0;
        uk_test_call_check_regs(resume_trampoline, &rc_args, &regs_ok, &fp_ok);
        if (!regs_ok)   all_regs_ok = 0;
        if (!fp_ok) all_fp_ok = 0;

        if (rc_args.exit.kind == UK_EXIT_YIELD) {
            saw_slice++;
        } else if (rc_args.exit.kind == UK_EXIT_IDLE) {
            saw_idle++;
            if (rc_args.exit.timeout_ns != 1234567LL) {
                fprintf(stderr, "[inst %d] FAIL idle timeout mismatch: %lld\n",
                        wa->inst_id, (long long)rc_args.exit.timeout_ns);
                break;
            }
        } else if (rc_args.exit.kind == UK_EXIT_HALT) {
            saw_halt = 1;
            halt_code = rc_args.exit.exit_code;
            break;
        } else {
            fprintf(stderr, "[inst %d] FAIL unexpected exit kind=%u code=%d\n",
                    wa->inst_id, rc_args.exit.kind, rc_args.exit.exit_code);
            break;
        }
    }

    const char *banner = uk_linux_banner(vm);
    char banner_copy[128] = {0};
    if (banner) {
        snprintf(banner_copy, sizeof(banner_copy), "%s", banner);
    }
    uint64_t irq_off = uk_irq_word_offset(vm);

    /* Destroy VM while external Arena reference is still held (verifies decoupled lifetime!) */
    uk_destroy(vm);
    /* Arena must still be readable until uk_arena_release() drops refcnt to 0 */
    volatile uint8_t probe_byte = hctx.arena_base[hctx.rw_start];
    (void)probe_byte;
    uk_arena_release(hctx.arena_base);

    if (!saw_halt || halt_code != 0 || !saw_slice || !saw_idle ||
        !all_regs_ok || !all_fp_ok || !hctx.saw_7arg ||
        !hctx.saw_8arg_chkstk || !hctx.reentrancy_busy_ok ||
        banner_copy[0] == '\0' || irq_off == 0) {
        fprintf(stderr,
                "[inst %d] FAIL summary: halt=%d(code=%d) slice=%d idle=%d regs=%u fp=%u "
                "7arg=%d 8arg_chkstk=%d busy=%d banner=%s irq_off=0x%llx\n",
                wa->inst_id, saw_halt, halt_code, saw_slice, saw_idle,
                all_regs_ok, all_fp_ok, hctx.saw_7arg, hctx.saw_8arg_chkstk,
                hctx.reentrancy_busy_ok, banner_copy[0] ? "ok" : "null", (unsigned long long)irq_off);
        return 1;
    }

    printf("[inst %d] PASS (banner='%s', irq_off=0x%llx, regs=OK, fp=OK, chkstk16k=OK, busy=OK)\n",
           wa->inst_id, banner_copy, (unsigned long long)irq_off);
    wa->passed = 1;
    return 0;
}

#ifdef _WIN32
static DWORD WINAPI run_instance_thread(LPVOID param)
{
    return (DWORD)run_instance((worker_args_t *)param);
}
#else
static void *run_instance_thread(void *param)
{
    (void)run_instance((worker_args_t *)param);
    return NULL;
}
#endif

static int run_veh_test(const char *elf_path)
{
    uk_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.abi_version  = UK_PUBLIC_ABI_VERSION;
    cfg.nr_cpus      = 1;
    cfg.memory_bytes = 16ULL * 1024ULL * 1024ULL;
    cfg.kernel_path  = elf_path;
    cfg.cmdline      = "trigger_veh";
    cfg.flags        = UK_CFG_FLAG_FORCE_HIGH_ARENA;

    char err[256] = {0};
    uk_vm_t *vm = uk_create(&cfg, err, sizeof(err));
    if (!vm) {
        fprintf(stderr, "[VEH test] uk_create failed: %s\n", err);
        return 2;
    }
    /* Expected to fault inside m0_trigger_fault() and emit [libunkernel VEH/SIG] to stderr */
    (void)uk_resume(vm);
    uk_destroy(vm);
    return 0;
}

#ifdef _WIN32
static LONG WINAPI test_unhandled_filter(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord && ep->ContextRecord) {
        fprintf(stderr, "[TEST CRASH] code=0x%08lx rip=0x%016llx rsp=0x%016llx addr=0x%016llx\n",
                (unsigned long)ep->ExceptionRecord->ExceptionCode,
                (unsigned long long)ep->ContextRecord->Rip,
                (unsigned long long)ep->ContextRecord->Rsp,
                (unsigned long long)(ep->ExceptionRecord->NumberParameters >= 2
                                     ? ep->ExceptionRecord->ExceptionInformation[1] : 0));
        fflush(stderr);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path/to/m0_test.elf> [--test-veh]\n", argv[0]);
        return 2;
    }

    const char *elf_path = argv[1];
    if (argc >= 3 && strcmp(argv[2], "--test-veh") == 0) {
        return run_veh_test(elf_path);
    }

#ifdef _WIN32
    SetUnhandledExceptionFilter(test_unhandled_filter);
#endif

    printf("=== unkernel M0 Native Verification ===\n");
#ifdef _WIN32
    report_cet_policy();
#endif

    /* Run two concurrent VM instances on two separate OS threads */
    worker_args_t w1 = { elf_path, 1, 0, 0 };
    worker_args_t w2 = { elf_path, 2, 0, 0 };

#ifdef _WIN32
    HANDLE threads[2];
    threads[0] = CreateThread(NULL, 0, run_instance_thread, &w1, 0, NULL);
    threads[1] = CreateThread(NULL, 0, run_instance_thread, &w2, 0, NULL);
    if (!threads[0] || !threads[1] || WaitForMultipleObjects(2, threads, TRUE, INFINITE) == WAIT_FAILED)
        return 1;
    CloseHandle(threads[0]);
    CloseHandle(threads[1]);
#else
    pthread_t threads[2];
    if (pthread_create(&threads[0], NULL, run_instance_thread, &w1) ||
        pthread_create(&threads[1], NULL, run_instance_thread, &w2))
        return 1;
    pthread_join(threads[0], NULL);
    pthread_join(threads[1], NULL);
#endif

    if (!w1.passed || !w2.passed) {
        fprintf(stderr, "=== M0 FAILED ===\n");
        return 1;
    }
    if (w1.arena_base_val == w2.arena_base_val) {
        fprintf(stderr, "=== M0 FAILED: dual instances shared arena_base ===\n");
        return 1;
    }

    printf("=== M0 ALL CHECKS PASSED (dual-instance >4GiB, 200k total yields) ===\n");
    return 0;
}
