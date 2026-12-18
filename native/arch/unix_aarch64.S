/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Central stack <-> freestanding ELF. Both sides use AAPCS64 for the
 * pointer/integer arguments here. Never touch Darwin's platform x18. */
.text
.p2align 2
.macro save_context
    stp x29, x30, [sp, #-176]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    stp d8, d9, [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]
    mrs x9, fpcr
    mrs x10, fpsr
    stp x9, x10, [sp, #160]
.endm

/* uk_arch_enter(ctx) */
#ifdef __APPLE__
.globl _uk_arch_enter
.private_extern _uk_arch_enter
_uk_arch_enter:
#else
.globl uk_arch_enter
.hidden uk_arch_enter
.type uk_arch_enter, %function
uk_arch_enter:
#endif
    save_context
    mov x9, sp
    str x9, [x0]
    ldr x9, [x0, #8]
    mov sp, x9
    ldr w10, [x0, #48]
    cbnz w10, 1f
    mov w10, #1
    str w10, [x0, #48]
    ldp x9, x0, [x0, #16]   /* entry, boot info or secondary idle task */
    mov x29, xzr
    mov x30, xzr
    msr fpcr, xzr
    msr fpsr, xzr
    br x9
1:  ldr x0, [x0, #40]       /* yield_ret */
    b 2f

/* uk_arch_yield(ctx, req) */
#ifdef __APPLE__
.globl _uk_arch_yield
.private_extern _uk_arch_yield
_uk_arch_yield:
#else
.globl uk_arch_yield
.hidden uk_arch_yield
.type uk_arch_yield, %function
uk_arch_yield:
#endif
    save_context
    mov x9, sp
    str x9, [x0, #8]
    str x1, [x0, #32]
    ldr x9, [x0]
    mov sp, x9
2:  ldp x9, x10, [sp, #160]
    msr fpcr, x9
    msr fpsr, x10
    ldp d14, d15, [sp, #144]
    ldp d12, d13, [sp, #128]
    ldp d10, d11, [sp, #112]
    ldp d8, d9, [sp, #96]
    ldp x27, x28, [sp, #80]
    ldp x25, x26, [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #176
    ret
#ifndef __APPLE__
.section .note.GNU-stack,"",%progbits
#endif
