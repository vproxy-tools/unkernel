/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Diagnostic-only Windows Vectored Exception Handler (VEH).
 * Prints exact ELF offset when an exception originates inside an active
 * VM Arena so llvm-symbolizer can map it back to vmlinux.elf source lines.
 * Never attempts unsafe arbitrary exception recovery.
 */
#include "internal.h"

static INIT_ONCE g_veh_once = INIT_ONCE_STATIC_INIT;

static char *append_str(char *p, const char *s)
{
    while (*s)
        *p++ = *s++;
    return p;
}

static char *append_hex64(char *p, uint64_t v)
{
    static const char hex[] = "0123456789abcdef";
    *p++ = '0';
    *p++ = 'x';
    int started = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint8_t nib = (uint8_t)((v >> shift) & 0xfU);
        if (nib || started || shift == 0) {
            *p++ = hex[nib];
            started = 1;
        }
    }
    return p;
}

static LONG CALLBACK uk_veh_handler(PEXCEPTION_POINTERS ep)
{
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord)
        return EXCEPTION_CONTINUE_SEARCH;

    uint64_t rip = (uint64_t)ep->ContextRecord->Rip;
    uint64_t arena_base = 0;
    uint64_t elf_offset = 0;
    if (!uk_arena_find_by_rip(rip, &arena_base, &elf_offset))
        return EXCEPTION_CONTINUE_SEARCH;

    char buf[320];
    char *p = buf;
    p = append_str(p, "[libunkernel VEH] exception=");
    p = append_hex64(p, (uint64_t)ep->ExceptionRecord->ExceptionCode);
    p = append_str(p, " rip=");
    p = append_hex64(p, rip);
    p = append_str(p, " arena_base=");
    p = append_hex64(p, arena_base);
    p = append_str(p, " elf_offset=");
    p = append_hex64(p, elf_offset);
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        p = append_str(p, " fault_addr=");
        p = append_hex64(p, (uint64_t)ep->ExceptionRecord->ExceptionInformation[1]);
    }
    p = append_str(p, "\r\n");

    HANDLE h_err = GetStdHandle(STD_ERROR_HANDLE);
    if (h_err && h_err != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h_err, buf, (DWORD)(p - buf), &written, NULL);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOL CALLBACK veh_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    (void)param;
    (void)ctx;
    AddVectoredExceptionHandler(1, uk_veh_handler);
    return TRUE;
}

void uk_veh_ensure_installed(void)
{
    InitOnceExecuteOnce(&g_veh_once, veh_init_cb, NULL, NULL);
}
