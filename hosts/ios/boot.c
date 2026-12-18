/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include "kernel_image.h"
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach-o/loader.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(expr) do { if (!(expr)) { fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); abort(); } } while (0)

struct console {
    uint8_t *base;
    uint64_t size, rw;
    char log[131072];
    size_t used;
    const char *input;
    dispatch_semaphore_t wake;
};

static int64_t output(void *p, uint64_t src, uint64_t n)
{
    struct console *c = p;
    REQUIRE(src >= 65536 && src <= c->size && n <= c->size - src);
    fwrite(c->base + src, 1, n, stdout);
    REQUIRE(n < sizeof(c->log) - c->used);
    memcpy(c->log + c->used, c->base + src, n);
    c->used += n;
    return n;
}

static int64_t input(void *p, uint64_t dst, uint64_t n)
{
    struct console *c = p;
    REQUIRE(dst >= c->rw && dst <= c->size && n <= c->size - dst);
    size_t len = strlen(c->input);
    if (len > n) len = n;
    memcpy(c->base + dst, c->input, len);
    c->input += len;
    return len;
}

static void notify(void *p)
{
    dispatch_semaphore_signal(((struct console *)p)->wake);
}

static void permissions(uint8_t *base, size_t off, int prot)
{
    vm_address_t addr = (vm_address_t)(base + off), start = addr;
    vm_size_t len;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object;
    REQUIRE(!vm_region_64(mach_task_self(), &start, &len, VM_REGION_BASIC_INFO_64,
                          (vm_region_info_t)&info, &count, &object));
    if (object)
        mach_port_deallocate(mach_task_self(), object);
    printf("offset=%#zx prot=%d\n", off, info.protection);
    REQUIRE(start <= addr && addr - start < len && info.protection == prot);
}

static void bad_headers(uint8_t *base)
{
    uint8_t copy[16384] __attribute__((aligned(8)));
    memcpy(copy, base, sizeof(copy));
    struct mach_header_64 *h = (void *)copy;
    REQUIRE(uk_macho_matches(h));
    uint8_t *p = (uint8_t *)(h + 1);
    for (unsigned i = 0; i < h->ncmds; ++i) {
        struct load_command *cmd = (void *)p;
        if (cmd->cmd == LC_UUID) {
            struct uuid_command *u = (void *)p;
            u->uuid[0] ^= 1;
            REQUIRE(!uk_macho_matches(h));
            u->uuid[0] ^= 1;
        } else if (cmd->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *s = (void *)p;
            s->vmaddr++;
            REQUIRE(!uk_macho_matches(h));
            s->vmaddr--;
            s->initprot ^= VM_PROT_WRITE;
            REQUIRE(!uk_macho_matches(h));
            s->initprot ^= VM_PROT_WRITE;
        }
        p += cmd->cmdsize;
    }
}

static void boundaries(uk_vm_t *vm, struct console *c)
{
    bad_headers(c->base);
    permissions(c->base, UK_IMAGE_ENTRY, 5);
    permissions(c->base, UK_IMAGE_RO, 1);
    permissions(c->base, UK_IMAGE_RW, 3);
    permissions(c->base, c->size - 1, 3);
    if (c->size < UK_IMAGE_CAPACITY) {
        permissions(c->base, c->size, 0);
        permissions(c->base, UK_IMAGE_CAPACITY - 1, 0);
    }
    permissions(c->base, UK_IMAGE_CAPACITY, 1);
    void *handle;
    REQUIRE(!uk_arena_retain_rw_slice(vm, 65535, 1, &handle));
    REQUIRE(!uk_arena_retain_rw_slice(vm, c->size - 1, 2, &handle));
    REQUIRE(!uk_arena_retain_rw_slice(vm, c->rw, UINT64_MAX, &handle));
    REQUIRE(uk_arena_retain_rw_slice(vm, c->size - 1, 1, &handle) == c->base + c->size - 1);
    REQUIRE(handle);
    volatile uint8_t *last = c->base + c->size - 1;
    REQUIRE(*last == 0);
    *last = 0xa5;
    REQUIRE(*last == 0xa5);
    *last = 0;
    REQUIRE(uk_stack_aligned((uintptr_t)c->base, UK_IMAGE_FLAGS));
    REQUIRE(uk_stack_aligned((uintptr_t)c->base, 0) == !((uintptr_t)c->base % 65536));
    uk_arena_release_handle(handle);
}

static void reject_bad_config(uk_config_t cfg)
{
    char error[256];
    uk_config_t bad = cfg;
    bad.kernel_path = cfg.initrd_path;
    REQUIRE(!uk_create(&bad, error, sizeof(error)));
    uint64_t sizes[] = {cfg.memory_bytes - 1, 1 << 20, UK_IMAGE_CAPACITY + 16384};
    for (int i = 0; i < 3; i++) {
        cfg.memory_bytes = sizes[i];
        REQUIRE(!uk_create(&cfg, error, sizeof(error)));
    }
}

struct destroy_test {
    uk_config_t cfg;
    uk_vm_t *vm;
    int called;
};

static int64_t destroy_callback(void *p, uint64_t src, uint64_t n)
{
    struct destroy_test *t = p;
    if (!t->called++) {
        uk_destroy(t->vm);
        char err[256];
        REQUIRE(!uk_create(&t->cfg, err, sizeof(err)) && strstr(err, "busy"));
    }
    return n;
}

static void lifecycle(uk_config_t cfg)
{
    char err[256];
    uk_config_t bad = cfg;
    bad.initrd_path = "/missing-initrd";
    REQUIRE(!uk_create(&bad, err, sizeof(err)) && !strstr(err, "busy"));
    struct contender { uk_vm_t *vm; char err[256]; } slots[2] = {0};
    struct contender *requests = slots;
    dispatch_apply(2, DISPATCH_APPLY_AUTO, ^(size_t i) {
        requests[i].vm = uk_create(&cfg, requests[i].err, sizeof(requests[i].err));
    });
    int winner = slots[0].vm ? 0 : 1;
    uk_vm_t *vm = slots[winner].vm;
    REQUIRE(vm && !slots[1-winner].vm && strstr(slots[1-winner].err, "busy"));
    void *handle;
    uint8_t *view = uk_arena_retain_rw_slice(vm, cfg.memory_bytes - 1, 1, &handle);
    REQUIRE(view && handle);
    *view = 0xac;
    uk_destroy(vm);
    REQUIRE(!uk_create(&cfg, err, sizeof(err)) && strstr(err, "busy") && *view == 0xac);
    uk_arena_release_handle(handle);

    struct destroy_test t = {.cfg = cfg};
    uk_host_ops_t ops = {.console_write = destroy_callback, .user_data = &t};
    t.cfg.ops = &ops;
    t.vm = uk_create(&t.cfg, err, sizeof(err));
    REQUIRE(t.vm);
    while (!t.called) {
        uk_exit_t e = uk_resume(t.vm);
        REQUIRE(e.kind != UK_EXIT_ERROR && (t.called || e.kind != UK_EXIT_HALT));
    }
    puts("PASS lifecycle");
}

void check_boot(const char *kernel, const char *initrd, unsigned mib, const char *test)
{
    static struct console c;
    memset(&c, 0, sizeof(c));
    c.input = "";
    c.wake = dispatch_semaphore_create(0);
    uk_host_ops_t ops = {.console_write = output, .console_read = input, .notify = notify,
                         .user_data = &c};
    int smp = !strcmp(test, "smp");
    int abi = !strcmp(test, "abi");
    uk_config_t cfg = {.abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = (UK_IMAGE_FLAGS & UK_IMG_FLAG_SMP) ? 2 : 1,
        .kernel_path = kernel, .initrd_path = initrd, .memory_bytes = (uint64_t)mib << 20,
        .ops = &ops, .cmdline = abi ? "console=hvc0 rdinit=/usr/bin/abitest" :
                                     "console=hvc0 rdinit=/init"};
    if (smp)
        cfg.cmdline = "console=hvc0 rdinit=/usr/bin/kwtest -- smp";
    reject_bad_config(cfg);
    if (getenv("LIFECYCLE") && mib == 512) {
        unsetenv("LIFECYCLE");
        lifecycle(cfg);
    }
    char error[256];
    uk_vm_t *vm = uk_create(&cfg, error, sizeof(error));
    if (!vm)
        fprintf(stderr, "uk_create failed %s\n", error);
    REQUIRE(vm);
    c.base = uk_arena_retain(vm, &c.size, &c.rw);
    printf("VM ram=%u cpus=%u test=%s base=%p residue=%lu\n", mib, cfg.nr_cpus, test,
           c.base, (uintptr_t)c.base % 65536);
    boundaries(vm, &c);
    int sent = 0;
    for (;;) {
        uk_exit_t e = uk_resume(vm);
        if (e.kind == UK_EXIT_HALT) {
            printf("halt=%d\n", e.exit_code);
            REQUIRE(!e.exit_code && strstr(c.log, "canary OK") && !strstr(c.log, "FAIL "));
            REQUIRE(smp ? strstr(c.log, "kwtest: 0 failure(s)") != NULL :
                    abi ? strstr(c.log, "abitest: 0 failure(s)") != NULL :
                    sent && strstr(c.log, "aarch64") && strstr(c.log, "PIPE_OK") &&
                    strstr(c.log, "child=42"));
            break;
        }
        REQUIRE(e.kind == UK_EXIT_IDLE || e.kind == UK_EXIT_YIELD);
        if (!smp && !abi && !sent && strstr(c.log, " # ")) {
            c.input = "uname -m; echo pipe_ok | tr a-z A-Z; sh -c 'echo child=$((6*7))'; poweroff\n";
            sent = 1;
        }
        if (*c.input)
            uk_raise_irq_mask(vm, 1U << 1);
        else if (e.kind == UK_EXIT_IDLE && e.timeout_ns)
            dispatch_semaphore_wait(c.wake, dispatch_time(DISPATCH_TIME_NOW,
                e.timeout_ns < 0 || e.timeout_ns > 10000000 ? 10000000 : e.timeout_ns));
    }
    c.base[c.size - 1] = 0xa5;
    uk_destroy(vm);
    REQUIRE(c.base[c.size - 1] == 0xa5);
    uk_arena_release(c.base);
    dispatch_release(c.wake);
    printf("PASS %s\n", test);
}
