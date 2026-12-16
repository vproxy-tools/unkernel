/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Boundary 2 context switch on Linux x86_64 (GAS / SysV AMD64 ABI):
 *   Central Stack (SysV x86_64) <-> Kernel Task Stack (SysV x86_64)
 *
 * Preserves all SysV callee-saved GPRs (rbx, rbp, r12..r15) plus the callee-saved
 * FP/SIMD control state (MXCSR and x87 FCW) across the boundary.
 *
 * Must match struct uk_vcpu_ctx offsets verified by UK_STATIC_ASSERT in internal.h:
 *   +0x00 central_sp
 *   +0x08 kernel_sp
 *   +0x10 entry_va
 *   +0x18 boot_info_va
 *   +0x20 active_req
 *   +0x28 yield_ret
 *   +0x30 started
 */

.text

/* void uk_arch_enter(uk_vcpu_ctx_t *vcpu) -- SysV x64: rdi = vcpu */
.globl uk_arch_enter
.hidden uk_arch_enter
.type uk_arch_enter, @function
uk_arch_enter:
    /* Entry: rsp % 16 == 8. Push 6 callee-saved GPRs (48B -> rsp % 16 == 8). */
    pushq   %rbx
    pushq   %rbp
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15

    /* Allocate 8 bytes (-> rsp % 16 == 0) to save MXCSR and x87 FCW. */
    subq    $8, %rsp
    stmxcsr 0(%rsp)
    fnstcw  4(%rsp)

    /* Save Central Stack pointer */
    movq    %rsp, 0x00(%rdi)

    /* Check cold start vs resume */
    cmpl    $0, 0x30(%rdi)
    jnz     .Lresume_kernel

    /* Cold start into ELF _start(const struct uk_boot_info *boot) [rdi = boot_info] */
    movl    $1, 0x30(%rdi)
    movq    0x08(%rdi), %rsp        /* 16-byte aligned kernel boot stack top */
    movq    0x10(%rdi), %rax        /* entry_va */
    movq    0x18(%rdi), %rdi        /* SysV arg0 = boot_info_va */
    xorl    %ebp, %ebp
    cld
    pushq   $0                      /* sentinel return address -> rsp % 16 == 8 */
    jmpq    *%rax

.Lresume_kernel:
    movq    0x08(%rdi), %rsp        /* restore saved kernel_sp */
    movq    0x28(%rdi), %rax        /* SysV return value = yield_ret */
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbx
    popq    %rbp
    cld
    ret
.size uk_arch_enter, .-uk_arch_enter

/* int64_t uk_arch_yield(uint64_t host_vcpu, struct uk_yield_req *req)
 * SysV x64 ABI: rdi = vcpu, rsi = req
 * Called from ELF via uk_boot_info->yield_entry function pointer.
 */
.globl uk_arch_yield
.hidden uk_arch_yield
.type uk_arch_yield, @function
uk_arch_yield:
    /* Save SysV x64 non-volatile GPRs on Kernel Stack */
    pushq   %rbp
    pushq   %rbx
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15

    /* Record kernel_sp and active_req */
    movq    %rsp, 0x08(%rdi)
    movq    %rsi, 0x20(%rdi)

    /* Switch back to Central Stack */
    movq    0x00(%rdi), %rsp

    /* Restore host x87 FCW and MXCSR */
    fldcw   4(%rsp)
    ldmxcsr 0(%rsp)
    addq    $8, %rsp

    /* Restore host SysV x64 non-volatile GPRs and return to uk_resume() */
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbp
    popq    %rbx
    cld
    ret
.size uk_arch_yield, .-uk_arch_yield

.section .note.GNU-stack,"",@progbits
