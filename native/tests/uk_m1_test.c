/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "unkernel.h"
#include "uk_syscall.h"

#ifdef _WIN32
#include <windows.h>
#include <conio.h>
#else
#include <sys/select.h>
#include <time.h>
#include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uk_xdp_device.h"

#define CONSOLE_IRQ (1U << 1)

static struct {
    uint8_t *arena;
    uint64_t size, rw;
    char log[65536];
    size_t used;
    const char *input;
} console;

#ifdef _WIN32
static uint64_t monotonic_ms(void)
{
    return (uint64_t)GetTickCount64();
}

static void sleep_ms(uint32_t ms)
{
    Sleep(ms);
}

static int stdin_has_byte(void)
{
    return _kbhit();
}

static int stdin_read_byte(void)
{
    return _getch();
}
#else
static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000U);
    nanosleep(&ts, NULL);
}

static int stdin_has_byte(void)
{
    fd_set rfds;
    struct timeval tv = {0, 0};
    FD_ZERO(&rfds);
    FD_SET(STDIN_FILENO, &rfds);
    return select(STDIN_FILENO + 1, &rfds, NULL, NULL, &tv) > 0;
}

static int stdin_read_byte(void)
{
    unsigned char ch = 0;
    return (read(STDIN_FILENO, &ch, 1) == 1) ? (int)ch : -1;
}
#endif

static int64_t output(void *ud, uint64_t src, uint64_t len)
{
    (void)ud;
    if (src < 65536 || src > console.size || len > console.size - src)
        return -14;
    const uint8_t *p = console.arena + src;
    fwrite(p, 1, (size_t)len, stdout);
    fflush(stdout);
    if (len < sizeof(console.log) - console.used) {
        memcpy(console.log + console.used, p, (size_t)len);
        console.used += (size_t)len;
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
        if (console.input && *console.input) {
            console.arena[dst + n++] = (uint8_t)*console.input++;
        } else if (!console.input && stdin_has_byte()) {
            int ch = stdin_read_byte();
            if (ch < 0)
                break;
            console.arena[dst + n++] = (uint8_t)ch;
        } else {
            break;
        }
    }
    return (int64_t)n;
}

int main(int argc, char **argv)
{
    int smp = argc == 5 && !strcmp(argv[4], "--smp");
    if ((argc != 4 && !smp) || (strcmp(argv[3], "abi") && strcmp(argv[3], "shell") &&
                               strcmp(argv[3], "ebpf") && strcmp(argv[3], "ebpf-ring") && strcmp(argv[3], "ebpf-pool") &&
                               strcmp(argv[3], "ebpf-core") && strcmp(argv[3], "ebpf-jit") &&
                               strcmp(argv[3], "ebpf-far") && strcmp(argv[3], "xdp") && strcmp(argv[3], "xdp-jit") &&
                               strcmp(argv[3], "xdp-control") && strcmp(argv[3], "xsk") && strcmp(argv[3], "xsk-jit") &&
                               strcmp(argv[3], "tutorial") && strcmp(argv[3], "tutorial-jit") &&
                               strcmp(argv[3], "interactive"))) {
        fprintf(stderr, "usage: uk_m1_test vmlinux.elf base.cpio "
                "abi|shell|ebpf|ebpf-ring|ebpf-pool|ebpf-core|ebpf-jit|ebpf-far|xdp|xdp-jit|xdp-control|xsk|xsk-jit|tutorial|tutorial-jit|interactive [--smp]\n");
        return 2;
    }
    int abi = !strcmp(argv[3], "abi");
    int tutorial_jit = !strcmp(argv[3], "tutorial-jit");
    int tutorial = tutorial_jit || !strcmp(argv[3], "tutorial");
    int xsk_jit = !strcmp(argv[3], "xsk-jit");
    int xsk = xsk_jit || !strcmp(argv[3], "xsk");
    int xdp_jit = !strcmp(argv[3], "xdp-jit");
    int original = !strcmp(argv[3], "xdp-control");
    int xdp = original || xdp_jit || !strcmp(argv[3], "xdp");
    int core = !strcmp(argv[3], "ebpf-core");
    int far_test = !strcmp(argv[3], "ebpf-far");
    int jit = far_test || !strcmp(argv[3], "ebpf-jit");
    int pool = core || jit || !strcmp(argv[3], "ebpf-pool");
    int ring = pool || !strcmp(argv[3], "ebpf-ring");
    int ebpf = ring || !strcmp(argv[3], "ebpf");
    int interactive = !strcmp(argv[3], "interactive");
    uk_host_ops_t ops = {0};
    ops.console_write = output;
    ops.console_read = input;
    ops.panic_write = panic_output;
    uk_config_t cfg = {0};
    cfg.abi_version = UK_PUBLIC_ABI_VERSION;
    cfg.nr_cpus = smp ? 2 : 1;
    cfg.memory_bytes = 512ULL << 20;
    cfg.kernel_path = argv[1];
    cfg.initrd_path = argv[2];
    cfg.cmdline = abi ? "console=hvc0 rdinit=/usr/bin/abitest" : "console=hvc0 rdinit=/init";
    if (ebpf)
        cfg.cmdline = ring ? "console=hvc0 kw.bpf_pool_test=1 rdinit=/usr/bin/kwtest -- ebpf-ring" :
                             "console=hvc0 rdinit=/usr/bin/kwtest -- ebpf";
    cfg.flags = UK_CFG_FLAG_FORCE_HIGH_ARENA;
    if (pool || xdp_jit || xsk_jit || tutorial_jit)
        cfg.flags |= UK_CFG_FLAG_BPF_JIT;
    if (core) {
        cfg.flags |= UK_CFG_FLAG_NATIVE_ONLY;
        cfg.cmdline = "console=hvc0 kw.bpf_jit_test=1";
    } else if (far_test) {
        cfg.flags |= UK_CFG_FLAG_BPF_FAR_TEST;
        cfg.cmdline = "console=hvc0 kw.bpf_pool_test=1 kw.bpf_jit_test=2 rdinit=/usr/bin/kwtest -- ebpf-jit";
    } else if (jit) {
        cfg.cmdline = "console=hvc0 kw.bpf_pool_test=1 kw.bpf_jit_test=1 rdinit=/usr/bin/kwtest -- ebpf-jit";
    }
    if (ring && !pool)
        cfg.cmdline = "console=hvc0 kw.bpf_pool_test=1 rdinit=/usr/bin/kwtest -- ebpf-denied";
    if (tutorial) {
        ops.device_call = xdp_device;
        cfg.cmdline = tutorial_jit ? "console=hvc0 kwumem=16M rdinit=/tutorial/check -- guest jit" :
                                     "console=hvc0 kwumem=16M rdinit=/tutorial/check -- guest";
    } else if (xsk) {
        ops.device_call = xdp_device;
        cfg.cmdline = xsk_jit ? "console=hvc0 rdinit=/usr/bin/kwtest -- xsk-jit" :
                                "console=hvc0 rdinit=/usr/bin/kwtest -- xsk";
    } else if (xdp) {
        ops.device_call = xdp_device;
        cfg.cmdline = original ? "console=hvc0 rdinit=/usr/bin/kwtest -- xdp-control" :
                      xdp_jit ? "console=hvc0 kwnet.xdp_test=1 rdinit=/usr/bin/kwtest -- xdp-jit" :
                                "console=hvc0 kwnet.xdp_test=1 rdinit=/usr/bin/kwtest -- xdp";
    }
    cfg.ops = &ops;
    char error[512];
    uk_vm_t *vm = uk_create(&cfg, error, sizeof(error));
    if (!vm) {
        fprintf(stderr, "%s\n", error);
        return 1;
    }
    console.arena = uk_arena_retain(vm, &console.size, &console.rw);
    peer.vm = vm;
    peer.base = console.arena;
    peer.size = console.size;
    peer.rw = console.rw;
    printf("arena=%p\n", (void *)console.arena);
    console.input = interactive ? NULL : "";
    uint64_t start = monotonic_ms();
    int sent = 0, ok = 0;
    for (;;) {
        uk_exit_t event = uk_resume(vm);
        if (event.kind == UK_EXIT_HALT) {
            printf("halt=%d\n", event.exit_code);
            ok = !event.exit_code && (uintptr_t)console.arena > 0x100000000ULL &&
                 uk_irq_word_offset(vm) >= console.rw && uk_linux_banner(vm) &&
                 strstr(console.log, "canary OK") &&
                 (!smp || strstr(console.log, "Brought up 1 node, 2 CPUs"));
#if defined(__aarch64__) || defined(_M_ARM64)
            if (jit)
                ok = ok && strstr(console.log, far_test ? "BPF arm64 JIT BLR/pointer/LLSC OK" :
                                                         "BPF arm64 JIT BL/pointer/LLSC OK");
#else
            if (core || jit)
                ok = ok && strstr(console.log, smp ? "BPF x86 JIT rel32/alignment/args/timed OK cpus=2" :
                                                      "BPF x86 JIT rel32/alignment/args/timed OK cpus=1");
#endif
            if (jit)
                ok = ok && strstr(console.log, smp ? "ebpf indirect tail calls cpus=2" : "ebpf indirect tail calls cpus=1");
            if (core)
                break;
            if (tutorial) {
                ok = ok && !peer.bad && !peer.count && peer.received == 30 && !peer.sent &&
                     strstr(console.log, "PASS xdp-tutorial advanced03");
            } else if (xsk) {
                ok = ok && xsk_peer_ok() && strstr(console.log, "ok   AF_XDP") &&
                     strstr(console.log, "kwtest: 0 failure(s)") && !strstr(console.log, "FAIL ");
            } else if (xdp) {
                ok = ok && xdp_peer_ok(original) && (original || strstr(console.log, "ok   BPF hooks")) &&
                     strstr(console.log, "ok   kwnet XDP") && strstr(console.log, "kwtest: 0 failure(s)");
            } else if (abi)
                ok = ok && strstr(console.log, "abitest: 0 failure(s)") && !strstr(console.log, "FAIL ");
            else if (ebpf)
                ok = ok && strstr(console.log, jit ? "ok   ebpf JIT" : "ok   ebpf interpreter") && strstr(console.log, "ok   seccomp:") &&
                     (!ring || strstr(console.log, "ok   ebpf ring buffer")) &&
                     (!ring || strstr(console.log, pool ? (smp ? "BPF code pool publish/execute/free OK cpus=2" :
                                                                "BPF code pool publish/execute/free OK cpus=1") :
                                                          "BPF code pool disabled OK")) &&
                     strstr(console.log, "kwtest: 0 failure(s)") && !strstr(console.log, "FAIL ");
            else if (!interactive)
                ok = ok && sent && strstr(console.log, " aarch64 ") &&
                     strstr(console.log, "M1_PIPE") && strstr(console.log, "child=42");
            break;
        }
        if (event.kind != UK_EXIT_IDLE && event.kind != UK_EXIT_YIELD)
            break;
        if (!interactive && monotonic_ms() - start > (tutorial ? 120000 : 60000))
            break;
        if (!interactive && !abi && !ebpf && !xdp && !xsk && !tutorial && !sent && strstr(console.log, " # ")) {
            console.input = "uname -a; echo m1_pipe | tr a-z A-Z; "
                            "/bin/sh -c 'echo child=$((6*7))'; poweroff\n";
            sent = 1;
        }
        if ((interactive && stdin_has_byte()) || (console.input && *console.input))
            uk_raise_irq_mask(vm, CONSOLE_IRQ);
        else if (event.kind == UK_EXIT_IDLE && event.timeout_ns)
            sleep_ms(event.timeout_ns < 0 || event.timeout_ns > 10000000 ? 10U :
                     (uint32_t)((event.timeout_ns + 999999) / 1000000));
    }
    uk_destroy(vm);
    uk_arena_release(console.arena);
    printf("M1 %s %s %s\n", smp ? "SMP" : "UP", argv[3], ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
