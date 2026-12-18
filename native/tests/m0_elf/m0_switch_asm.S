/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Boundary 1 (ELF-internal) Task A <-> Task B switch for M0 verification.
 */
.text

/* void m0_task_switch(uint64_t *prev_sp_slot, uint64_t next_sp) */
.globl m0_task_switch
.type  m0_task_switch, @function
m0_task_switch:
#ifdef __aarch64__
	stp	d8, d9, [sp, #-160]!
	stp	d10, d11, [sp, #16]
	stp	d12, d13, [sp, #32]
	stp	d14, d15, [sp, #48]
	stp	x19, x20, [sp, #64]
	stp	x21, x22, [sp, #80]
	stp	x23, x24, [sp, #96]
	stp	x25, x26, [sp, #112]
	stp	x27, x28, [sp, #128]
	stp	x29, x30, [sp, #144]
	mov	x2, sp
	str	x2, [x0]
	mov	sp, x1
	ldp	x29, x30, [sp, #144]
	ldp	x27, x28, [sp, #128]
	ldp	x25, x26, [sp, #112]
	ldp	x23, x24, [sp, #96]
	ldp	x21, x22, [sp, #80]
	ldp	x19, x20, [sp, #64]
	ldp	d14, d15, [sp, #48]
	ldp	d12, d13, [sp, #32]
	ldp	d10, d11, [sp, #16]
	ldp	d8, d9, [sp], #160
	ret

#else
    pushq   %rbp
    pushq   %rbx
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15
    movq    %rsp, (%rdi)
    movq    %rsi, %rsp
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbx
    popq    %rbp
    ret
#endif
.size m0_task_switch, .-m0_task_switch

/* Entry trampoline for newly initialized task stack */
.globl m0_task_trampoline
.type  m0_task_trampoline, @function
m0_task_trampoline:
#ifdef __aarch64__
	mov	x0, x20
	blr	x19
	brk	#0
#else
    /* Initial stack prepared by C has: [rsp] = entry_fn, [rsp+8] = arg */
    popq    %rax
    popq    %rdi
    /* Align rsp % 16 == 0 before calling entry_fn(arg) */
    andq    $-16, %rsp
    callq   *%rax
1:
    ud2
    jmp     1b
#endif
.size m0_task_trampoline, .-m0_task_trampoline
