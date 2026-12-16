; SPDX-License-Identifier: GPL-2.0-or-later
; Copyright (C) 2026 unkernel contributors
;
; Boundary 2 context switch on Windows x64 (MASM / ml64.exe):
;   Central Stack (MS x64 ABI) <-> Kernel Task Stack (SysV x64 ABI)
;
; Must match struct uk_vcpu_ctx offsets verified by UK_STATIC_ASSERT in internal.h:
;   +0x00 central_sp
;   +0x08 kernel_sp
;   +0x10 entry_va
;   +0x18 boot_info_va
;   +0x20 active_req
;   +0x28 yield_ret
;   +0x30 started

OPTION CASEMAP:NONE

.code

; void uk_arch_enter(uk_vcpu_ctx_t *vcpu)
; MS x64 ABI: rcx = vcpu
uk_arch_enter PROC PUBLIC
    ; Entry: rsp % 16 == 8. Push 8 MS x64 non-volatile GPRs (64 bytes -> rsp % 16 == 8).
    push    rbx
    push    rbp
    push    rdi
    push    rsi
    push    r12
    push    r13
    push    r14
    push    r15

    ; Allocate 184 (0B8h) bytes -> rsp % 16 == 0 for aligned XMM6..15 saves.
    sub     rsp, 0B8h
    movaps  xmmword ptr [rsp + 000h], xmm6
    movaps  xmmword ptr [rsp + 010h], xmm7
    movaps  xmmword ptr [rsp + 020h], xmm8
    movaps  xmmword ptr [rsp + 030h], xmm9
    movaps  xmmword ptr [rsp + 040h], xmm10
    movaps  xmmword ptr [rsp + 050h], xmm11
    movaps  xmmword ptr [rsp + 060h], xmm12
    movaps  xmmword ptr [rsp + 070h], xmm13
    movaps  xmmword ptr [rsp + 080h], xmm14
    movaps  xmmword ptr [rsp + 090h], xmm15
    stmxcsr dword ptr   [rsp + 0A0h]
    fnstcw  word ptr    [rsp + 0A4h]

    ; Save Central Stack pointer
    mov     qword ptr [rcx + 00h], rsp

    ; Check cold start vs resume
    mov     eax, dword ptr [rcx + 30h]
    test    eax, eax
    jnz     resume_kernel

    ; Cold start into ELF _start(const struct uk_boot_info *boot) [SysV ABI: rdi = boot_info]
    mov     dword ptr [rcx + 30h], 1
    mov     rsp, qword ptr [rcx + 08h]      ; 16-byte aligned kernel boot stack top
    mov     rdi, qword ptr [rcx + 18h]      ; SysV arg0 = boot_info_va
    mov     rax, qword ptr [rcx + 10h]      ; entry_va
    xor     ebp, ebp
    cld
    push    0                               ; sentinel return address -> rsp % 16 == 8
    jmp     rax

resume_kernel:
    mov     rsp, qword ptr [rcx + 08h]      ; restore saved kernel_sp
    mov     rax, qword ptr [rcx + 28h]      ; SysV return value = yield_ret
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    pop     rbp
    cld
    ret
uk_arch_enter ENDP

; int64_t uk_arch_yield(uint64_t host_vcpu, struct uk_yield_req *req)
; SysV x64 ABI: rdi = vcpu, rsi = req
; Called from ELF via uk_boot_info->yield_entry function pointer.
uk_arch_yield PROC PUBLIC
    ; Save SysV x64 non-volatile GPRs on Kernel Stack
    push    rbp
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    ; Record kernel_sp and active_req
    mov     qword ptr [rdi + 08h], rsp
    mov     qword ptr [rdi + 20h], rsi

    ; Switch back to Central Stack
    mov     rsp, qword ptr [rdi + 00h]

    ; Restore host x87 FCW, MXCSR, XMM6..XMM15
    fldcw   word ptr    [rsp + 0A4h]
    ldmxcsr dword ptr   [rsp + 0A0h]
    movaps  xmm6,  xmmword ptr [rsp + 000h]
    movaps  xmm7,  xmmword ptr [rsp + 010h]
    movaps  xmm8,  xmmword ptr [rsp + 020h]
    movaps  xmm9,  xmmword ptr [rsp + 030h]
    movaps  xmm10, xmmword ptr [rsp + 040h]
    movaps  xmm11, xmmword ptr [rsp + 050h]
    movaps  xmm12, xmmword ptr [rsp + 060h]
    movaps  xmm13, xmmword ptr [rsp + 070h]
    movaps  xmm14, xmmword ptr [rsp + 080h]
    movaps  xmm15, xmmword ptr [rsp + 090h]
    add     rsp, 0B8h

    ; Restore MS x64 non-volatile GPRs and return to uk_resume()
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rdi
    pop     rbp
    pop     rbx
    cld
    ret
uk_arch_yield ENDP

END
