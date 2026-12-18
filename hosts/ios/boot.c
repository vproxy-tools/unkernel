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

void check_boot(const char *kernel, const char *initrd, unsigned mib, const char *test)
{
    static struct console c;
    memset(&c, 0, sizeof(c));
    c.input = "";
    c.wake = dispatch_semaphore_create(0);
    uk_host_ops_t ops = {.console_write = output, .console_read = input, .notify = notify,
                         .user_data = &c};
    int abi = !strcmp(test, "abi");
    uk_config_t cfg = {.abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = 1,
        .kernel_path = kernel, .initrd_path = initrd, .memory_bytes = (uint64_t)mib << 20,
        .ops = &ops, .cmdline = abi ? "console=hvc0 rdinit=/usr/bin/abitest" :
                                     "console=hvc0 rdinit=/init"};
    reject_bad_config(cfg);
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
            REQUIRE(abi ? strstr(c.log, "abitest: 0 failure(s)") != NULL :
                    sent && strstr(c.log, "aarch64") && strstr(c.log, "PIPE_OK") &&
                    strstr(c.log, "child=42"));
            break;
        }
        REQUIRE(e.kind == UK_EXIT_IDLE || e.kind == UK_EXIT_YIELD);
        if (!abi && !sent && strstr(c.log, " # ")) {
            c.input = "uname -m; echo pipe_ok | tr a-z A-Z; sh -c 'echo child=$((6*7))'; poweroff\n";
            sent = 1;
        }
        if (*c.input)
            uk_raise_irq_mask(vm, 1U << 1);
        else if (e.kind == UK_EXIT_IDLE && e.timeout_ns)
            dispatch_semaphore_wait(c.wake, dispatch_time(DISPATCH_TIME_NOW,
                e.timeout_ns < 0 || e.timeout_ns > 10000000 ? 10000000 : e.timeout_ns));
    }
    uk_destroy(vm);
    uk_arena_release(c.base);
    dispatch_release(c.wake);
    printf("PASS %s\n", test);
}
