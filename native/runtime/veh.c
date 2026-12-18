/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Diagnostic-only crash handler (Windows VEH / POSIX SIGSEGV+SIGBUS chaining handler).
 * Prints exact ELF offset when an exception/signal originates inside an active
 * VM Arena so llvm-symbolizer can map it back to vmlinux.elf source lines.
 * Never attempts unsafe arbitrary exception recovery.
 */
#ifndef _WIN32
#define _GNU_SOURCE
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#ifdef __APPLE__
#include <sys/ucontext.h>
#else
#include <ucontext.h>
#endif
#include <unistd.h>
#endif

#include "internal.h"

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

#ifdef _WIN32

static INIT_ONCE g_veh_once = INIT_ONCE_STATIC_INIT;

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

#else /* POSIX */

static pthread_once_t   g_sig_once = PTHREAD_ONCE_INIT;
static struct sigaction g_prev_sigsegv;
static struct sigaction g_prev_sigbus;

static void uk_chain_prev(int sig, siginfo_t *info, void *uctx, const struct sigaction *prev)
{
    if ((prev->sa_flags & SA_SIGINFO) && prev->sa_sigaction) {
        prev->sa_sigaction(sig, info, uctx);
        return;
    }
    if (prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN) {
        prev->sa_handler(sig);
        return;
    }
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigaction(sig, &dfl, NULL);
    raise(sig);
}

static void uk_sig_handler(int sig, siginfo_t *info, void *uctx)
{
    const struct sigaction *prev = (sig == SIGBUS) ? &g_prev_sigbus : &g_prev_sigsegv;
    uint64_t rip = 0;
#if defined(__linux__) && defined(__x86_64__)
    if (uctx) {
        const ucontext_t *uc = (const ucontext_t *)uctx;
        rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
    }
#elif defined(__linux__) && defined(__aarch64__)
    if (uctx)
        rip = ((ucontext_t *)uctx)->uc_mcontext.pc;
#elif defined(__APPLE__) && defined(__aarch64__)
    if (uctx)
        rip = ((ucontext_t *)uctx)->uc_mcontext->__ss.__pc;
#endif

    uint64_t arena_base = 0;
    uint64_t elf_offset = 0;
    if (!rip || !uk_arena_find_by_rip(rip, &arena_base, &elf_offset)) {
        uk_chain_prev(sig, info, uctx, prev);
        return;
    }

    char buf[320];
    char *p = buf;
    p = append_str(p, "[libunkernel SIG] signal=");
    p = append_hex64(p, (uint64_t)(unsigned int)sig);
    p = append_str(p, " rip=");
    p = append_hex64(p, rip);
    p = append_str(p, " arena_base=");
    p = append_hex64(p, arena_base);
    p = append_str(p, " elf_offset=");
    p = append_hex64(p, elf_offset);
    if (info) {
        p = append_str(p, " fault_addr=");
        p = append_hex64(p, (uint64_t)(uintptr_t)info->si_addr);
    }
    p = append_str(p, "\n");

    ssize_t ignored = write(STDERR_FILENO, buf, (size_t)(p - buf));
    (void)ignored;

    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigaction(sig, &dfl, NULL);
    raise(sig);
}

static void sig_init_cb(void)
{
    if (getenv("UNKERNEL_NO_SIGNAL_HANDLER") != NULL)
        return;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = uk_sig_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);

    sigaction(SIGSEGV, &sa, &g_prev_sigsegv);
    sigaction(SIGBUS, &sa, &g_prev_sigbus);
}

void uk_veh_ensure_installed(void)
{
    pthread_once(&g_sig_once, sig_init_cb);
}

#endif
