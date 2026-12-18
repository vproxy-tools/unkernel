/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Minimal freestanding LP64 PIE ELF for M0 verification:
 *   - .note.unkernel image info
 *   - RELATIVE + weak-undef GLOB_DAT relocations
 *   - Aligned 64 KiB task stacks with +0x00 STACK_END_MAGIC / +0x08 self / +0x10 canary
 *   - Boundary-1 Task A <-> Task B switching (zero -ffixed-r15)
 *   - 100,000 Central <-> Kernel round-trips via uk_boot_info.yield_entry
 *   - Structured uk_device_req_t (7-arg & 8-arg)
 *   - Deliberate FP control scrambling to test host ABI boundary preservation
 *   - Optional VEH fault trigger when cmdline contains "trigger_veh"
 */
#include <stdint.h>
#include <stddef.h>
#include "uk_runtime_abi.h"

#define M0_THREAD_SIZE     65536ULL
#define M0_STACK_END_MAGIC 0x57AC6E9DULL
#define M0_NATIVE_CANARY   0xCAFEF00D12345678ULL

/* Embedded .note.unkernel section */
struct uk_note_section {
    uint32_t             namesz;
    uint32_t             descsz;
    uint32_t             type;
    char                 name[12]; /* "UNKERNEL\0" padded to 4-byte boundary (9 -> 12) */
    struct uk_image_info info;
};

__attribute__((section(".note.unkernel"), aligned(4), used))
static const struct uk_note_section g_unkernel_note = {
    .namesz = sizeof(UK_ELF_NOTE_NAME), /* 9 including NUL */
    .descsz = sizeof(struct uk_image_info),
    .type   = UK_ELF_NOTE_TYPE_INFO,
    .name   = UK_ELF_NOTE_NAME,
    .info   = {
        .runtime_abi_version = UK_RUNTIME_ABI_VERSION,
        .device_abi_version  = UK_DEVICE_ABI_VERSION,
#ifdef __aarch64__
        .arch                = UK_ARCH_AARCH64,
#else
        .arch                = UK_ARCH_X86_64,
#endif
        .flags               = 0,
        .thread_size         = (uint32_t)M0_THREAD_SIZE,
        ._reserved           = 0,
    },
};

/* Exercise GLOB_DAT / weak-undef resolution (must resolve to 0) */
extern void m0_weak_undef_sym(void) __attribute__((weak));

/* Exercise real RELATIVE relocations in .rela.dyn (volatile prevents -O2 folding) */
static const char g_banner[] = "unkernel-m0-test-elf 1.0 (pie)";
const char * volatile g_relocated_banner_ptr = g_banner;
static void scramble_fp_state(void);
void (* volatile g_relocated_fn_ptr)(void) = scramble_fp_state;

/* Static kernel globals (in RW .bss) */
static uint32_t g_host_irqs = 0;
static uint64_t g_prof_dummy = 0;
static struct uk_boot_info g_boot;
static uk_yield_fn_t g_yield_fn = NULL;

/* Two 64 KiB aligned task stacks (64 KiB alignment guaranteed because arena_base >= 64 KiB aligned) */
static uint8_t g_task_a_stack[M0_THREAD_SIZE] __attribute__((aligned(65536)));
static uint8_t g_task_b_stack[M0_THREAD_SIZE] __attribute__((aligned(65536)));

static uint64_t g_main_sp = 0;
static uint64_t g_task_a_sp = 0;
static uint64_t g_task_b_sp = 0;

static volatile uint64_t g_task_a_ticks = 0;
static volatile uint64_t g_task_b_ticks = 0;
static volatile uint32_t g_stack_self_errors = 0;
static volatile uint32_t g_canary_errors = 0;

extern void m0_task_switch(uint64_t *prev_sp_slot, uint64_t next_sp);
extern void m0_task_trampoline(void);

static inline uint64_t read_current_sp(void)
{
    uint64_t sp;
#ifdef __aarch64__
    __asm__ volatile("mov %0, sp" : "=r"(sp));
#else
    __asm__ volatile("movq %%rsp, %0" : "=r"(sp));
#endif
    return sp;
}

static inline uint64_t get_stack_self_token(void)
{
    uint64_t base = read_current_sp() & ~(M0_THREAD_SIZE - 1ULL);
    return *(const volatile uint64_t *)(base + 0x08ULL);
}

static inline void verify_stack_sentinels(uint64_t expected_token)
{
    uint64_t base = read_current_sp() & ~(M0_THREAD_SIZE - 1ULL);
    uint64_t magic  = *(const volatile uint64_t *)(base + 0x00ULL);
    uint64_t self   = get_stack_self_token();
    uint64_t canary = *(const volatile uint64_t *)(base + 0x10ULL);
    if (self != expected_token)
        g_stack_self_errors++;
    if (magic != M0_STACK_END_MAGIC || canary != M0_NATIVE_CANARY)
        g_canary_errors++;
}

static inline uint64_t ptr_to_gpa(const void *p)
{
    return (uint64_t)(uintptr_t)p - g_boot.arena_base;
}

static int64_t do_yield(struct uk_yield_req *req)
{
    return g_yield_fn(g_boot.host_vcpu, req);
}

static void con_puts(const char *s)
{
    uint64_t len = 0;
    while (s[len])
        len++;
    struct uk_yield_req req = {0};
    req.kind     = UK_YIELD_CON_WRITE;
    req.basic.a0 = ptr_to_gpa(s);
    req.basic.a1 = len;
    do_yield(&req);
}

static int str_contains(const char *hay, const char *needle)
{
    if (!hay || !needle)
        return 0;
    for (uint64_t i = 0; hay[i]; i++) {
        uint64_t j = 0;
        while (needle[j] && hay[i + j] == needle[j])
            j++;
        if (needle[j] == '\0')
            return 1;
    }
    return 0;
}

/* Change the ELF's rounding mode before returning to the host. */
__attribute__((noinline))
static void scramble_fp_state(void)
{
#ifdef __aarch64__
    __asm__ volatile("msr fpcr, %0\n\tmsr fpsr, %1"
                     : : "r"(3ULL << 22), "r"(1ULL << 27) : "memory");
#else
    uint64_t poison[2] = { 0xBAD0F00DDEADCAFEULL, 0x1337C0DE55AA9966ULL };
    uint32_t mxcsr_mod = 0x7F80U; /* round toward zero + masked exceptions */
    __asm__ volatile(
        "movdqu (%0), %%xmm6\n\t"
        "movdqu (%0), %%xmm7\n\t"
        "movdqu (%0), %%xmm8\n\t"
        "movdqu (%0), %%xmm9\n\t"
        "movdqu (%0), %%xmm10\n\t"
        "movdqu (%0), %%xmm11\n\t"
        "movdqu (%0), %%xmm12\n\t"
        "movdqu (%0), %%xmm13\n\t"
        "movdqu (%0), %%xmm14\n\t"
        "movdqu (%0), %%xmm15\n\t"
        "ldmxcsr %1\n\t"
        :
        : "r"(poison), "m"(mxcsr_mod)
        : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
          "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory"
    );
#endif
}

/* Exercise deep ELF kernel stack usage (12 KiB frame) without overflowing 64 KiB task stack */
__attribute__((noinline))
static uint64_t probe_elf_stack_depth(uint64_t seed)
{
    volatile uint8_t buf[12288];
    for (uint64_t i = 0; i < sizeof(buf); i += 64)
        buf[i] = (uint8_t)((seed + i) & 0xFFU);
    uint64_t acc = 0;
    for (uint64_t i = 0; i < sizeof(buf); i += 64)
        acc += buf[i];
    return acc;
}

/* Deliberate fault function for VEH + llvm-symbolizer & Guard page verification */
__attribute__((noinline))
static void m0_trigger_fault(void)
{
    volatile uint64_t *bad = (volatile uint64_t *)(uintptr_t)(g_boot.arena_base + 0x1230ULL);
    *bad = 0xDEADULL;
}

static void init_task_stack(uint8_t *stack_mem, uint64_t self_token,
                            void (*entry)(uint64_t), uint64_t arg, uint64_t *out_sp)
{
    /* Bottom sentinels: +0x00 STACK_END_MAGIC, +0x08 self, +0x10 native_canary */
    *(uint64_t *)(stack_mem + 0x00ULL) = M0_STACK_END_MAGIC;
    *(uint64_t *)(stack_mem + 0x08ULL) = self_token;
    *(uint64_t *)(stack_mem + 0x10ULL) = M0_NATIVE_CANARY;
    *(uint64_t *)(stack_mem + 0x18ULL) = 0ULL;

    /* Prepare initial switch frame at top of stack */
    uint64_t *sp = (uint64_t *)(stack_mem + M0_THREAD_SIZE);
#ifdef __aarch64__
    sp -= 20;
    for (unsigned i = 0; i < 20; i++)
        sp[i] = 0;
    sp[8] = (uintptr_t)entry; /* x19 */
    sp[9] = arg;              /* x20 */
    sp[19] = (uintptr_t)m0_task_trampoline;
#else
    *(--sp) = arg;                                 /* popped into rdi by trampoline */
    *(--sp) = (uint64_t)(uintptr_t)entry;          /* popped into rax by trampoline */
    *(--sp) = (uint64_t)(uintptr_t)m0_task_trampoline; /* return address for m0_task_switch */
    *(--sp) = 0; /* rbp */
    *(--sp) = 0; /* rbx */
    *(--sp) = 0; /* r12 */
    *(--sp) = 0; /* r13 */
    *(--sp) = 0; /* r14 */
    *(--sp) = 0; /* r15 */
#endif
    *out_sp = (uint64_t)(uintptr_t)sp;
}

static void task_a_fn(uint64_t rounds)
{
    for (uint64_t i = 0; i < rounds; i++) {
        verify_stack_sentinels(0xAAAA0001ULL);
        if (i == 0)
            (void)probe_elf_stack_depth(i + 1);
        g_task_a_ticks++;
        m0_task_switch(&g_task_a_sp, g_task_b_sp);
    }
    /* Return control to boot task */
    m0_task_switch(&g_task_a_sp, g_main_sp);
}

static void task_b_fn(uint64_t rounds)
{
    for (uint64_t i = 0; i < rounds; i++) {
        verify_stack_sentinels(0xBBBB0002ULL);
        if (i == 0)
            (void)probe_elf_stack_depth(i + 2);
        g_task_b_ticks++;
        /* Yield from inside Task B to verify Central Stack switch from arbitrary task stack */
        if ((i & 31ULL) == 0) {
            struct uk_yield_req req = {0};
            req.kind = UK_YIELD_CLOCK_MONO;
            (void)do_yield(&req);
        }
        m0_task_switch(&g_task_b_sp, g_task_a_sp);
    }
    m0_task_switch(&g_task_b_sp, g_main_sp);
}

__attribute__((section(".text._start"), noreturn))
void _start(const struct uk_boot_info *boot)
{
    /* Copy boot info locally */
    g_boot = *boot;
    g_yield_fn = (uk_yield_fn_t)(uintptr_t)g_boot.yield_entry;

    /* 1. Verify GLOB_DAT weak-undef resolved to 0 and RELATIVE works */
    int32_t exit_code = 0;
    if ((uintptr_t)m0_weak_undef_sym != 0) {
        exit_code = 10;
        goto halt_now;
    }
    if (g_relocated_banner_ptr != g_banner || g_relocated_banner_ptr[0] != 'u') {
        exit_code = 11;
        goto halt_now;
    }

    /* 2. Register host_irqs / banner / prof via Layer 2 ABI */
    {
        struct uk_kernel_reg kr = {
            .host_irqs_gpa      = ptr_to_gpa(&g_host_irqs),
            .linux_banner_gpa   = ptr_to_gpa(g_banner),
            .prof_gpa           = ptr_to_gpa(&g_prof_dummy),
            .secondary_entry_va = 0,
        };
        struct uk_yield_req req = {0};
        req.kind     = UK_YIELD_REGISTER;
        req.basic.a0 = ptr_to_gpa(&kr);
        if (do_yield(&req) != 0) {
            exit_code = 12;
            goto halt_now;
        }
    }

    /* The low 64 KiB can contain a readable Mach-O header. Reject guest
     * ranges here, before dispatch to host callbacks, on every platform. */
    for (unsigned kind = UK_YIELD_CON_WRITE; kind <= UK_YIELD_CON_READ; ++kind) {
        struct uk_yield_req req = { .kind = kind };
        req.basic.a0 = 65535;
        req.basic.a1 = 1;
        if (do_yield(&req) != -14) {
            exit_code = 41;
            goto halt_now;
        }
        req.basic.a0 = g_boot.ram_size - 1;
        req.basic.a1 = UINT64_MAX;
        if (do_yield(&req) != -14) {
            exit_code = 42;
            goto halt_now;
        }
    }

    /* 3. Optional VEH test trigger via cmdline */
    if (g_boot.cmdline_gpa != 0) {
        const char *cmdline = (const char *)(uintptr_t)(g_boot.arena_base + g_boot.cmdline_gpa);
        if (str_contains(cmdline, "trigger_veh")) {
            m0_trigger_fault();
        }
    }

    /* 4. Verify native fast-paths: clock_monotonic, clock_realtime, random_get */
    {
        struct uk_yield_req req = {0};
        req.kind = UK_YIELD_CLOCK_MONO;
        int64_t t1 = do_yield(&req);
        int64_t t2 = do_yield(&req);
        if (t1 <= 0 || t2 < t1) {
            exit_code = 13;
            goto halt_now;
        }

        req.kind = UK_YIELD_CLOCK_REAL;
        int64_t rt = do_yield(&req);
        if (rt <= 0) {
            exit_code = 14;
            goto halt_now;
        }

        uint64_t rnd[4] = {0, 0, 0, 0};
        req.kind = UK_YIELD_RANDOM;
        req.basic.a0 = ptr_to_gpa(rnd);
        req.basic.a1 = sizeof(rnd);
        if (do_yield(&req) != 0 || (rnd[0] | rnd[1] | rnd[2] | rnd[3]) == 0) {
            exit_code = 15;
            goto halt_now;
        }
    }

    /* 5. Verify structured uk_device_req_t with 7 args (kwcam) & 8 args + host __chkstk callback */
    {
        struct uk_yield_req req = {0};
        req.kind             = UK_YIELD_DEVICE;
        req.device.device_id = 7; /* kwcam */
        req.device.op_id     = 42;
        req.device.argc      = 7;
        req.device.flags     = 0;
        req.device.args[0]   = 0x34363248ULL; /* H264 */
        req.device.args[1]   = 1280ULL;
        req.device.args[2]   = 720ULL;
        req.device.args[3]   = 30ULL;
        req.device.args[4]   = 1ULL;
        req.device.args[5]   = 2000000ULL;
        req.device.args[6]   = 60ULL;
        req.device.args[7]   = 0x5555555555555555ULL;
        int64_t r7 = do_yield(&req);
        int64_t expect7 = (int64_t)(req.device.args[0] + req.device.args[1] + req.device.args[2] +
                                    req.device.args[3] + req.device.args[4] + req.device.args[5] +
                                    req.device.args[6]);
        if (r7 != expect7 || req.device.result != expect7) {
            exit_code = 16;
            goto halt_now;
        }

        /* 8-arg call triggers host MSVC 16 KiB __chkstk test + re-entrancy UK_EXIT_BUSY check */
        req.device.device_id = 99;
        req.device.op_id     = 1;
        req.device.argc      = 8;
        for (uint64_t i = 0; i < 8; i++)
            req.device.args[i] = 0x1000ULL + i;
        int64_t r8 = do_yield(&req);
        if (r8 != 0x0C4E5700LL || req.device.result != 0x0C4E5700LL) {
            exit_code = 17;
            goto halt_now;
        }
    }

    /* 6. Boundary-1 Dual-Task Switching (Task A <-> Task B) with aligned-stack self + canary check */
    {
        init_task_stack(g_task_a_stack, 0xAAAA0001ULL, task_a_fn, 512, &g_task_a_sp);
        init_task_stack(g_task_b_stack, 0xBBBB0002ULL, task_b_fn, 512, &g_task_b_sp);
        m0_task_switch(&g_main_sp, g_task_a_sp);
        if (g_task_a_ticks != 512 || g_task_b_ticks != 512 ||
            g_stack_self_errors != 0 || g_canary_errors != 0) {
            exit_code = 18;
            goto halt_now;
        }
    }

    /* 7. Scramble FP state via relocated fn ptr, then yield SLICE and IDLE */
    g_relocated_fn_ptr();
    {
        struct uk_yield_req req = {0};
        req.kind = UK_YIELD_SLICE;
        do_yield(&req);
    }

    scramble_fp_state();
    {
        struct uk_yield_req req = {0};
        req.kind = UK_YIELD_IDLE;
        req.basic.a0 = 1234567ULL; /* timeout_ns */
        do_yield(&req);
    }

    /* 8. 100,000 Central <-> Kernel round-trip stress test */
    {
        struct uk_yield_req req = {0};
        for (uint32_t i = 0; i < 100000U; i++) {
            if ((i & 0x3FFFU) == 0)
                scramble_fp_state();
            req.kind = UK_YIELD_CLOCK_MONO;
            (void)do_yield(&req);
        }
    }

    /* Verify boot stack sentinels intact too */
    {
        uint64_t base = read_current_sp() & ~(M0_THREAD_SIZE - 1ULL);
        if (*(const volatile uint64_t *)(base + 0x00ULL) != M0_STACK_END_MAGIC ||
            *(const volatile uint64_t *)(base + 0x10ULL) != 0xD1CEB007CAFEBABEULL) {
            exit_code = 19;
            goto halt_now;
        }
    }

    con_puts("[m0_elf] all checks passed (100k yields + dual-task + 8-arg device + FP scramble)\n");

halt_now:
    for (;;) {
        struct uk_yield_req req = {0};
        req.kind = UK_YIELD_HALT;
        req.basic.a0 = (uint64_t)(int64_t)exit_code;
        do_yield(&req);
    }
}
