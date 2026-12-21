/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "unkernel.h"
#include "uk_syscall_types.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "IRQ FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define CONSOLE (1U << 1)
#define SOCKET_IRQ (1U << UK_IRQ_SOCK)

#include "test_event.h"

struct fixture {
    uk_vm_t *vm;
    event_t wake, go, done, interrupt;
    int spin, stop;
    uint8_t *base;
    uint64_t size, rw;
    char log[65536];
    size_t used;
    const char *input;
    int sent, delivered;
};

static void notify(void *data)
{
    struct fixture *f = data;
    signal_event(&f->wake);
}

static THREAD_FN worker(void *data)
{
    struct fixture *f = data;
    CHECK(wait_for(&f->go, 30000));
    if (f->spin) {
        /* Let CPU 0 re-enter the guest after a slice. */
        CHECK(!wait_for(&f->done, 2));
        signal_event(&f->interrupt);
        uk_raise_irq_mask(f->vm, CONSOLE);
    } else if (f->stop) {
        uk_request_stop(f->vm);
    } else {
        uk_raise_irq_mask(f->vm, SOCKET_IRQ);
    }
    /* A watchdog only. The host's actual idle wait has no deadline. */
    CHECK(wait_for(&f->done, 15000));
    return 0;
}

static int64_t output(void *data, uint64_t src, uint64_t len)
{
    struct fixture *f = data;
    CHECK(src <= f->size && len <= f->size - src && len < sizeof(f->log) - f->used);
    memcpy(f->log + f->used, f->base + src, (size_t)len);
    f->used += (size_t)len;
    return (int64_t)len;
}

static int64_t input(void *data, uint64_t dst, uint64_t len)
{
    struct fixture *f = data;
    CHECK(dst >= f->rw && dst <= f->size && len <= f->size - dst);
    if (len && wait_for(&f->interrupt, 0)) {
        f->base[dst] = 3; /* Ctrl-C */
        f->delivered = 1;
        return 1;
    }
    size_t n = 0;
    while (n < len && *f->input)
        f->base[dst + n++] = (uint8_t)*f->input++;
    return (int64_t)n;
}

static void busy(struct fixture *f)
{
    int started = 0;
    for (;;) {
        uk_exit_t e = uk_resume(f->vm);
        if (e.kind == UK_EXIT_HALT) {
            CHECK(!e.exit_code && started && f->delivered && strstr(f->log, "IRQ_DONE"));
            CHECK(strstr(f->log, "canary OK"));
            printf("halt=%d canary OK\n", e.exit_code);
            return;
        }
        CHECK(e.kind == UK_EXIT_YIELD || e.kind == UK_EXIT_IDLE);
        if (!f->sent && strstr(f->log, " # ")) {
            f->sent = 1;
            /* Keep both CPUs busy on SMP so CPU 0 cannot park while the
             * shell spins on CPU 1. The foreground shell handles Ctrl-C. */
            f->input = "if [ $(nproc) -gt 1 ]; then (while :; do :; done) & fi; "
                       "trap 'echo IRQ\"\"_DONE; poweroff' INT; echo IRQ\"\"_SPIN; while :; do :; done\n";
            uk_raise_irq_mask(f->vm, CONSOLE);
        }
        if (!started && e.kind == UK_EXIT_YIELD && strstr(f->log, "IRQ_SPIN")) {
            started = 1;
            signal_event(&f->go);
        }
        if (e.kind == UK_EXIT_IDLE) {
            CHECK(!started || f->delivered);
            int ms = e.timeout_ns < 0 ? -1 : (int)((e.timeout_ns + 999999) / 1000000);
            wait_for(&f->wake, ms);
        }
    }
}

static void idle(struct fixture *f)
{
    CHECK(uk_resume(f->vm).kind == UK_EXIT_YIELD);
    uk_raise_irq_mask(f->vm, SOCKET_IRQ);
    CHECK(wait_for(&f->wake, 0));
    CHECK(uk_resume(f->vm).kind == UK_EXIT_YIELD);
    uk_exit_t e = uk_resume(f->vm);
    CHECK(e.kind == UK_EXIT_IDLE && e.timeout_ns == -1);
    signal_event(&f->go);
    CHECK(wait_for(&f->wake, -1));
    e = uk_resume(f->vm);
    CHECK(e.kind == UK_EXIT_HALT && e.exit_code == 0);
}

static void run(const char *image, const char *initrd, uint32_t cpus, int stop)
{
    struct fixture f = { .input = "", .spin = initrd != NULL, .stop = stop };
    init_event(&f.wake);
    init_event(&f.go);
    init_event(&f.done);
    init_event(&f.interrupt);
    uk_host_ops_t ops = { .user_data = &f, .notify = notify, .console_write = output, .console_read = input };
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = cpus, .memory_bytes = 512ULL << 20,
        .kernel_path = image, .initrd_path = initrd, .ops = &ops,
        .cmdline = initrd ? "console=hvc0 rdinit=/init" : "idle"
    };
    char err[256];
    f.vm = uk_create(&cfg, err, sizeof(err));
    if (!f.vm)
        fprintf(stderr, "%s\n", err);
    CHECK(f.vm);
    f.base = uk_arena_retain(f.vm, &f.size, &f.rw);
#ifdef _WIN32
    thread_t t = CreateThread(NULL, 0, worker, &f, 0, NULL);
    CHECK(t);
#else
    thread_t t;
    CHECK(!pthread_create(&t, NULL, worker, &f));
#endif
    if (f.spin)
        busy(&f);
    else
        idle(&f);
    signal_event(&f.done);
#ifdef _WIN32
    CHECK(WaitForSingleObject(t, 30000) == WAIT_OBJECT_0);
    CloseHandle(t);
#else
    CHECK(!pthread_join(t, NULL));
#endif
    uk_destroy(f.vm);
    uk_arena_release(f.base);
    finish(&f.wake);
    finish(&f.go);
    finish(&f.done);
    finish(&f.interrupt);
    printf("PASS IRQ cpus=%u %s\n", cpus, initrd ? "busy" : stop ? "stop" : "idle");
}

#ifdef UK_IOS
/* iOS loads a signed Linux image and cannot load the synthetic ELF. */
void check_irq(const char *kernel, const char *initrd, uint32_t cpus)
{
    run(kernel, initrd, cpus, 0);
}
#else
int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: uk_irq_test syscall.elf up.elf smp.elf base.cpio\n");
        return 2;
    }
    for (uint32_t cpus = 1; cpus <= 2; ++cpus) {
        run(argv[1], NULL, cpus, 0);
        run(argv[1], NULL, cpus, 1);
        run(argv[1 + cpus], argv[4], cpus, 0);
    }
    return 0;
}
#endif
