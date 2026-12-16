; SPDX-License-Identifier: GPL-2.0-or-later
; Copyright (C) 2026 unkernel contributors
;
; Hardware-level XMM6..XMM15 & MXCSR preservation verifier for M0.
; void uk_test_call_check_xmm(void (*fn)(void *), void *ctx,
;                             uint32_t *out_xmm_ok, uint32_t *out_mxcsr_ok)

OPTION CASEMAP:NONE

.data
ALIGN 16
xmm_sentinels LABEL OWORD
    DQ 01111111111111106h, 0AAAAAAAA00000006h ; xmm6
    DQ 01111111111111107h, 0AAAAAAAA00000007h ; xmm7
    DQ 01111111111111108h, 0AAAAAAAA00000008h ; xmm8
    DQ 01111111111111109h, 0AAAAAAAA00000009h ; xmm9
    DQ 0111111111111110Ah, 0AAAAAAAA0000000Ah ; xmm10
    DQ 0111111111111110Bh, 0AAAAAAAA0000000Bh ; xmm11
    DQ 0111111111111110Ch, 0AAAAAAAA0000000Ch ; xmm12
    DQ 0111111111111110Dh, 0AAAAAAAA0000000Dh ; xmm13
    DQ 0111111111111110Eh, 0AAAAAAAA0000000Eh ; xmm14
    DQ 0111111111111110Fh, 0AAAAAAAA0000000Fh ; xmm15

.code

uk_test_call_check_xmm PROC PUBLIC
    ; Entry: rsp % 16 == 8. Push 8 regs (64B) -> rsp % 16 == 8.
    push    rbx
    push    rbp
    push    rdi
    push    rsi
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12, rcx    ; fn
    mov     r13, rdx    ; ctx
    mov     r14, r8     ; out_xmm_ok
    mov     r15, r9     ; out_mxcsr_ok

    ; Allocate 0D8h (216 = 13*16 + 8) -> rsp % 16 == 0!
    ; [rsp + 000h..01Fh]: 32B shadow space for call r12
    ; [rsp + 020h..0BFh]: saved caller XMM6..XMM15 (160B, aligned 16)
    ; [rsp + 0C0h]:       saved MXCSR (4B)
    ; [rsp + 0C4h]:       post-call MXCSR (4B)
    sub     rsp, 0D8h

    ; Save caller's XMM6..XMM15 and MXCSR
    movaps  xmmword ptr [rsp + 020h], xmm6
    movaps  xmmword ptr [rsp + 030h], xmm7
    movaps  xmmword ptr [rsp + 040h], xmm8
    movaps  xmmword ptr [rsp + 050h], xmm9
    movaps  xmmword ptr [rsp + 060h], xmm10
    movaps  xmmword ptr [rsp + 070h], xmm11
    movaps  xmmword ptr [rsp + 080h], xmm12
    movaps  xmmword ptr [rsp + 090h], xmm13
    movaps  xmmword ptr [rsp + 0A0h], xmm14
    movaps  xmmword ptr [rsp + 0B0h], xmm15
    stmxcsr dword ptr   [rsp + 0C0h]

    ; Load sentinel patterns into XMM6..XMM15
    lea     rax, xmm_sentinels
    movaps  xmm6,  xmmword ptr [rax + 000h]
    movaps  xmm7,  xmmword ptr [rax + 010h]
    movaps  xmm8,  xmmword ptr [rax + 020h]
    movaps  xmm9,  xmmword ptr [rax + 030h]
    movaps  xmm10, xmmword ptr [rax + 040h]
    movaps  xmm11, xmmword ptr [rax + 050h]
    movaps  xmm12, xmmword ptr [rax + 060h]
    movaps  xmm13, xmmword ptr [rax + 070h]
    movaps  xmm14, xmmword ptr [rax + 080h]
    movaps  xmm15, xmmword ptr [rax + 090h]

    ; Invoke target fn(ctx)
    mov     rcx, r13
    call    r12

    ; Check MXCSR first
    stmxcsr dword ptr [rsp + 0C4h]
    mov     eax, dword ptr [rsp + 0C0h]
    xor     eax, dword ptr [rsp + 0C4h]
    mov     edx, 0
    test    eax, eax
    sete    dl
    mov     dword ptr [r15], edx

    ; Verify every bit of XMM6..XMM15 against xmm_sentinels
    lea     rax, xmm_sentinels
    mov     ebx, 1 ; assume ok

    pcmpeqb xmm6,  xmmword ptr [rax + 000h]
    pmovmskb ecx,  xmm6
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm7,  xmmword ptr [rax + 010h]
    pmovmskb ecx,  xmm7
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm8,  xmmword ptr [rax + 020h]
    pmovmskb ecx,  xmm8
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm9,  xmmword ptr [rax + 030h]
    pmovmskb ecx,  xmm9
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm10, xmmword ptr [rax + 040h]
    pmovmskb ecx,  xmm10
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm11, xmmword ptr [rax + 050h]
    pmovmskb ecx,  xmm11
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm12, xmmword ptr [rax + 060h]
    pmovmskb ecx,  xmm12
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm13, xmmword ptr [rax + 070h]
    pmovmskb ecx,  xmm13
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm14, xmmword ptr [rax + 080h]
    pmovmskb ecx,  xmm14
    cmp     ecx,   0FFFFh
    jne     xmm_fail

    pcmpeqb xmm15, xmmword ptr [rax + 090h]
    pmovmskb ecx,  xmm15
    cmp     ecx,   0FFFFh
    je      xmm_done

xmm_fail:
    xor     ebx, ebx

xmm_done:
    mov     dword ptr [r14], ebx

    ; Restore caller's MXCSR and XMM6..XMM15
    ldmxcsr dword ptr   [rsp + 0C0h]
    movaps  xmm6,  xmmword ptr [rsp + 020h]
    movaps  xmm7,  xmmword ptr [rsp + 030h]
    movaps  xmm8,  xmmword ptr [rsp + 040h]
    movaps  xmm9,  xmmword ptr [rsp + 050h]
    movaps  xmm10, xmmword ptr [rsp + 060h]
    movaps  xmm11, xmmword ptr [rsp + 070h]
    movaps  xmm12, xmmword ptr [rsp + 080h]
    movaps  xmm13, xmmword ptr [rsp + 090h]
    movaps  xmm14, xmmword ptr [rsp + 0A0h]
    movaps  xmm15, xmmword ptr [rsp + 0B0h]

    add     rsp, 0D8h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rdi
    pop     rbp
    pop     rbx
    ret
uk_test_call_check_xmm ENDP

END
