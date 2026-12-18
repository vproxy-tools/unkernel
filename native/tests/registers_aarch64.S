/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Seed nonvolatile registers and check them and FPCR/FPSR around uk_resume. */
.text
.p2align 2
#ifdef __APPLE__
.globl _uk_test_call_check_regs
_uk_test_call_check_regs:
#else
.globl uk_test_call_check_regs
uk_test_call_check_regs:
#endif
    stp x29, x30, [sp, #-192]!
    mov x29, sp
    stp x2, x3, [sp, #16]
    mrs x9, fpcr
    mrs x10, fpsr
    stp x9, x10, [sp, #32]
    msr fpsr, xzr
    stp x19, x20, [sp, #48]
    stp x21, x22, [sp, #64]
    stp x23, x24, [sp, #80]
    stp x25, x26, [sp, #96]
    stp x27, x28, [sp, #112]
    stp d8, d9, [sp, #128]
    stp d10, d11, [sp, #144]
    stp d12, d13, [sp, #160]
    stp d14, d15, [sp, #176]
    .irp n,19,20,21,22,23,24,25,26,27,28
        mov x\n, #\n
    .endr
    .irp n,8,9,10,11,12,13,14,15
        mov x9, #\n
        fmov d\n, x9
    .endr
    mov x9, x0
    mov x0, x1
    blr x9
    ldp x2, x3, [sp, #16]
    mov w10, #0
    .irp n,19,20,21,22,23,24,25,26,27,28
        cmp x\n, #\n
        b.ne 1f
    .endr
    .irp n,8,9,10,11,12,13,14,15
        fmov x9, d\n
        cmp x9, #\n
        b.ne 1f
    .endr
    mov w10, #1
1:  str w10, [x2]
    mrs x9, fpcr
    mrs x11, fpsr
    ldp x10, x12, [sp, #32]
    cmp x9, x10
    cset w9, eq
    tst x11, #(1 << 27)    /* ELF's sticky saturation bit */
    csel w9, w9, wzr, eq
    msr fpsr, x12
    str w9, [x3]
    msr fpcr, x10
    ldp d14, d15, [sp, #176]
    ldp d12, d13, [sp, #160]
    ldp d10, d11, [sp, #144]
    ldp d8, d9, [sp, #128]
    ldp x27, x28, [sp, #112]
    ldp x25, x26, [sp, #96]
    ldp x23, x24, [sp, #80]
    ldp x21, x22, [sp, #64]
    ldp x19, x20, [sp, #48]
    ldp x29, x30, [sp], #192
    ret
#ifndef __APPLE__
.section .note.GNU-stack,"",%progbits
#endif
