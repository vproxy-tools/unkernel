/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Boundary 1 (ELF-internal) Task A <-> Task B switch for M0 verification.
 * Standard SysV x86_64 callee-saved registers only; zero -ffixed-r15 dependency.
 */
.text

/* void m0_task_switch(uint64_t *prev_sp_slot, uint64_t next_sp) */
.globl m0_task_switch
.type  m0_task_switch, @function
m0_task_switch:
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
.size m0_task_switch, .-m0_task_switch

/* Entry trampoline for newly initialized task stack */
.globl m0_task_trampoline
.type  m0_task_trampoline, @function
m0_task_trampoline:
    /* Initial stack prepared by C has: [rsp] = entry_fn, [rsp+8] = arg */
    popq    %rax
    popq    %rdi
    /* Align rsp % 16 == 0 before calling entry_fn(arg) */
    andq    $-16, %rsp
    callq   *%rax
1:
    ud2
    jmp     1b
.size m0_task_trampoline, .-m0_task_trampoline
