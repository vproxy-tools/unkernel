/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Hardware-level MXCSR & x87 FCW + SysV callee-saved GPR preservation verifier for M0 on Linux x86_64.
 * (In SysV AMD64 ABI, XMM0..15 are caller-saved while MXCSR control bits, x87 FCW,
 *  and rbx/rbp/r12..r15 are callee-saved.)
 *
 * void uk_test_call_check_xmm(void (*fn)(void *), void *ctx,
 *                             uint32_t *out_xmm_ok, uint32_t *out_mxcsr_ok)
 */

.text
.globl uk_test_call_check_xmm
.type uk_test_call_check_xmm, @function
uk_test_call_check_xmm:
    /* Entry: rsp % 16 == 8. Push 6 callee-saved GPRs (48B -> rsp % 16 == 8). */
    pushq   %rbx
    pushq   %rbp
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15

    movq    %rdi, %r12          /* fn */
    movq    %rsi, %r13          /* ctx */
    movq    %rdx, %r14          /* out_xmm_ok (used for FCW+GPR check on SysV) */
    movq    %rcx, %r15          /* out_mxcsr_ok */

    /* Load sentinel into rbx and rbp to verify SysV GPR preservation across switch */
    movabsq $0x1122334455667788, %rbx
    movabsq $0x99AABBCCDDEEFF01, %rbp

    /* Allocate 24 bytes (rsp % 16 == 0):
     *   [rsp + 0]: saved MXCSR
     *   [rsp + 4]: post-call MXCSR
     *   [rsp + 8]: saved FCW (2B)
     *   [rsp + 10]: post-call FCW (2B)
     */
    subq    $24, %rsp
    stmxcsr 0(%rsp)
    fnstcw  8(%rsp)

    movq    %r13, %rdi
    callq   *%r12

    /* Check MXCSR control bits (mask out sticky exception status flags bits 0..5) */
    stmxcsr 4(%rsp)
    movl    0(%rsp), %eax
    xorl    4(%rsp), %eax
    andl    $0xFFFFFFC0, %eax
    xorl    %edx, %edx
    testl   %eax, %eax
    sete    %dl
    movl    %edx, (%r15)

    /* Check x87 FCW and sentinel GPRs (rbx, rbp) */
    fnstcw  10(%rsp)
    movzwl  8(%rsp), %eax
    cmpw    10(%rsp), %ax
    jne     .Lfail

    movabsq $0x1122334455667788, %rax
    cmpq    %rax, %rbx
    jne     .Lfail
    movabsq $0x99AABBCCDDEEFF01, %rax
    cmpq    %rax, %rbp
    jne     .Lfail

    movl    $1, (%r14)
    jmp     .Ldone

.Lfail:
    movl    $0, (%r14)

.Ldone:
    ldmxcsr 0(%rsp)
    fldcw   8(%rsp)
    addq    $24, %rsp

    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbp
    popq    %rbx
    ret
.size uk_test_call_check_xmm, .-uk_test_call_check_xmm

.section .note.GNU-stack,"",@progbits
