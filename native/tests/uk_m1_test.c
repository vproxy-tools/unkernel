/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "unkernel.h"
#include <windows.h>
#include <conio.h>
#include <stdio.h>
#include <string.h>

#define CONSOLE_IRQ (1U << 1)

static struct {
    uint8_t *arena;
    uint64_t size, rw;
    char log[65536];
    size_t used;
    const char *input;
} console;

static int64_t output(void *ud, uint64_t src, uint64_t len)
{
    (void)ud;
    if (src < 65536 || src > console.size || len > console.size - src)
        return -14;
    const uint8_t *p = console.arena + src;
    fwrite(p, 1, len, stdout);
    fflush(stdout);
    if (len < sizeof(console.log) - console.used) {
        memcpy(console.log + console.used, p, len);
        console.used += len;
    }
    return (int64_t)len;
}

static void panic_output(void *ud, uint64_t src, uint64_t len)
{
    output(ud, src, len);
}

static int64_t input(void *ud, uint64_t dst, uint64_t len)
{
    (void)ud;
    if (dst < console.rw || dst > console.size || len > console.size - dst)
        return -14;
    size_t n = 0;
    while (n < len) {
        if (console.input && *console.input)
            console.arena[dst + n++] = (uint8_t)*console.input++;
        else if (!console.input && _kbhit())
            console.arena[dst + n++] = (uint8_t)_getch();
        else
            break;
    }
    return (int64_t)n;
}

int main(int argc, char **argv)
{
    if (argc != 4 || (strcmp(argv[3], "abi") && strcmp(argv[3], "shell") &&
                      strcmp(argv[3], "interactive"))) {
        fprintf(stderr, "usage: uk_m1_test vmlinux.elf base.cpio abi|shell|interactive\n");
        return 2;
    }
    int abi = !strcmp(argv[3], "abi");
    int interactive = !strcmp(argv[3], "interactive");
    uk_host_ops_t ops = {0};
    ops.console_write = output;
    ops.console_read = input;
    ops.panic_write = panic_output;
    uk_config_t cfg = {0};
    cfg.abi_version = UK_PUBLIC_ABI_VERSION;
    cfg.nr_cpus = 1;
    cfg.memory_bytes = 512ULL << 20;
    cfg.kernel_path = argv[1];
    cfg.initrd_path = argv[2];
    cfg.cmdline = abi ? "console=hvc0 rdinit=/usr/bin/abitest" : "console=hvc0 rdinit=/init";
    cfg.flags = UK_CFG_FLAG_FORCE_HIGH_ARENA;
    cfg.ops = &ops;
    char error[512];
    uk_vm_t *vm = uk_create(&cfg, error, sizeof(error));
    if (!vm) {
        fprintf(stderr, "%s\n", error);
        return 1;
    }
    console.arena = uk_arena_retain(vm, &console.size, &console.rw);
    printf("arena=%p\n", (void *)console.arena);
    console.input = interactive ? NULL : "";
    ULONGLONG start = GetTickCount64();
    int sent = 0, ok = 0;
    for (;;) {
        uk_exit_t event = uk_resume(vm);
        if (event.kind == UK_EXIT_HALT) {
            printf("halt=%d\n", event.exit_code);
            ok = !event.exit_code && (uintptr_t)console.arena > UK_MAX_MEMORY_BYTES &&
                 uk_irq_word_offset(vm) >= console.rw && uk_linux_banner(vm) &&
                 strstr(console.log, "canary OK");
            if (abi)
                ok = ok && strstr(console.log, "abitest: 0 failure(s)") && !strstr(console.log, "FAIL ");
            else if (!interactive)
                ok = ok && sent && strstr(console.log, " aarch64 ") &&
                     strstr(console.log, "M1_PIPE") && strstr(console.log, "child=42");
            break;
        }
        if (event.kind != UK_EXIT_IDLE && event.kind != UK_EXIT_YIELD)
            break;
        if (!interactive && GetTickCount64() - start > 60000)
            break;
        if (!interactive && !abi && !sent && strstr(console.log, " # ")) {
            console.input = "uname -a; echo m1_pipe | tr a-z A-Z; "
                            "/bin/sh -c 'echo child=$((6*7))'; poweroff\n";
            sent = 1;
        }
        if ((interactive && _kbhit()) || (console.input && *console.input))
            uk_raise_irq_mask(vm, CONSOLE_IRQ);
        else if (event.kind == UK_EXIT_IDLE && event.timeout_ns)
            Sleep(event.timeout_ns < 0 || event.timeout_ns > 10000000 ? 10 :
                  (DWORD)((event.timeout_ns + 999999) / 1000000));
    }
    uk_destroy(vm);
    uk_arena_release(console.arena);
    printf("M1 %s %s\n", argv[3], ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
