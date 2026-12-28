/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include "kernel_image.h"
#include "uk_host_syscall.h"
#include "tests/kwsock.h"
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <errno.h>
#include <mach-o/loader.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../native/tests/uk_xdp_device.h"

#define REQUIRE(expr) do { if (!(expr)) { fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); abort(); } } while (0)

struct console {
    uint8_t *base;
    uint64_t size, rw;
    char log[131072];
    size_t used;
    const char *input;
    size_t line;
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
    for (size_t i = c->used - n; i < c->used; ++i) {
        if (c->log[i] != '\n')
            continue;
        if (!strncmp(c->log + c->line, "@RAM ", 5)) {
            struct task_vm_info info;
            mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
            REQUIRE(!task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count));
            char phase[16];
            REQUIRE(sscanf(c->log + c->line, "@RAM %15s", phase) == 1);
            printf("\nSAMPLE %s %llu\n", phase, info.phys_footprint);
        }
        c->line = i + 1;
    }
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

static void bad_reports(uk_vm_t *vm)
{
    uk_arena_t *a = vm->arena;
    uint64_t page = a->alignment, vec = a->size - page, g = vec - page;
    struct uk_free_range *ranges = (void *)(a->base + vec);
    ranges[0] = (struct uk_free_range){g, page};
    a->base[g] = 0xa5;
    void *handle;
    REQUIRE(uk_arena_retain_rw_slice(vm, g - 1, 1, &handle));
    struct uk_free_range invalid[] = {
        {g - page, 0}, {g - page + 1, page}, {g - page, page - 1},
        {a->size, page}, {g - page, UINT64_MAX}, {0, page}, {UK_IMAGE_RW, page},
        {vec, page}, {g, page}, {g - page, page}, {g - page * 2, page}
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
        ranges[1] = invalid[i];
        REQUIRE(uk_report_free(a, vec, 2, g - page * 2) == -EINVAL);
        REQUIRE(a->base[g] == 0xa5);
    }
    REQUIRE(uk_report_free(a, vec, 0, 0) == -EINVAL);
    REQUIRE(uk_report_free(a, vec, UK_REPORT_MAX + 1, 0) == -EINVAL);
    REQUIRE(uk_report_free(a, a->size - 1, 1, 0) == -EINVAL);
    uk_arena_release_handle(handle);
    memset(a->base + g, 0, page * 2);
    puts("PASS invalid batches");
}

static uk_vm_t *registered_vm(uk_config_t *cfg, char *error, uint64_t cap, const char *probe)
{
    uk_syscall_table_t table;
    REQUIRE(!uk_host_syscalls_init_all(&table));
    table.file = NULL;
    REQUIRE(table.socket && table.socket->create == uk_host_socket_create);
    if (probe)
        kwsock_register(&table, table.socket, uk_host_socket_inspect, uk_host_socket_monitor,
                        uk_host_socket_fail_start, uk_host_socket_connect_count,
                        uk_host_socket_starts, cfg->ops, probe);
    puts("BUILTIN host syscalls");
    uk_vm_t *vm = uk_create_with_syscalls(cfg, &table, error, cap);
    if (vm) {
        const struct uk_boot_info *boot = (const void *)vm->vcpus[0].ctx.boot_info_va;
        REQUIRE((boot->flags & (UK_BOOT_FLAG_HOST_SOCKET | UK_BOOT_FLAG_HOST_FILE)) ==
                (table.socket && table.socket->create ? UK_BOOT_FLAG_HOST_SOCKET : 0));
    }
    return vm;
}

void check_boot(const char *kernel, const char *initrd, unsigned mib, const char *test)
{
    if (!strncmp(test, "kwfile-", 7)) {
        extern void check_file(const char *, const char *, unsigned, const char *);
        check_file(kernel, initrd,
                   1 + (UK_IMAGE_FLAGS & UK_IMG_FLAG_SMP), test + 7);
        return;
    }
    if (!strcmp(test, "isolation")) {
        extern void check_isolation(const char *, const char *, unsigned);
        check_isolation(kernel, initrd, mib);
        return;
    }
    static struct console c;
    memset(&c, 0, sizeof(c));
    c.input = "";
    c.wake = dispatch_semaphore_create(0);
    uk_host_ops_t ops = {.console_write = output, .console_read = input, .notify = notify,
                         .user_data = &c};
    const char *mode = getenv("REPORT") ?: "map";
    int pressure = !strcmp(test, "scatter") || !strcmp(test, "cluster");
    int smp = !strcmp(test, "smp");
    int abi = !strcmp(test, "abi");
    int ebpf = !strcmp(test, "ebpf");
    int original = !strcmp(test, "xdp-control");
    int xsk = !strcmp(test, "xsk");
    int tutorial = !strcmp(test, "tutorial");
    int xdp = original || !strcmp(test, "xdp");

    const char *probe = !strncmp(test, "kwsock-", 7) ? test + 7 : NULL;
    char cmdline[160];
    uk_config_t cfg = {.abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = 1 + (UK_IMAGE_FLAGS & UK_IMG_FLAG_SMP),
        .kernel_path = kernel, .initrd_path = initrd, .memory_bytes = (uint64_t)mib << 20,
        .ops = &ops, .cmdline = abi ? "console=hvc0 rdinit=/usr/bin/abitest" :
                                     "console=hvc0 rdinit=/init"};
    if (smp)
        cfg.cmdline = "console=hvc0 rdinit=/usr/bin/kwtest -- smp";
    if (tutorial) {
        ops.device_call = xdp_device;
        cfg.cmdline = "console=hvc0 kwumem=16M rdinit=/tutorial/check -- guest";
    } else if (xsk) {
        ops.device_call = xdp_device;
        cfg.cmdline = "console=hvc0 rdinit=/usr/bin/kwtest -- xsk";
    } else if (xdp) {
        ops.device_call = xdp_device;
        cfg.cmdline = original ? "console=hvc0 rdinit=/usr/bin/kwtest -- xdp-control" :
                                 "console=hvc0 kwnet.xdp_test=1 rdinit=/usr/bin/kwtest -- xdp";
    }
    if (ebpf) {
        cfg.flags |= UK_CFG_FLAG_BPF_JIT; /* never granted on iOS */
        cfg.cmdline = "console=hvc0 kw.bpf_pool_test=1 rdinit=/usr/bin/kwtest -- ebpf-denied";
    }
    if (probe) {
        if (!strcmp(probe, "smp4") || !strcmp(probe, "order4")) {
            REQUIRE(UK_IMAGE_FLAGS & UK_IMG_FLAG_SMP);
            cfg.nr_cpus = 4;
            probe = !strcmp(probe, "smp4") ? "smp" : "order";
        }
        REQUIRE(!strcmp(probe, "objects") || !strcmp(probe, "disabled") ||
                !strcmp(probe, "dns") || !strcmp(probe, "interfaces") ||
                !strcmp(probe, "smp") || !strcmp(probe, "order") || !strcmp(probe, "ipv6") ||
                !strcmp(probe, "udp") || !strcmp(probe, "udp-denied") || !strcmp(probe, "udp-control") ||
                !strcmp(probe, "events") || !strcmp(probe, "arm-fail") || !strcmp(probe, "irq-fail") ||
                !strcmp(probe, "blocking") || !strcmp(probe, "epoll") ||
                !strcmp(probe, "connect") || !strcmp(probe, "tcp") ||
                !strcmp(probe, "listen-denied") || !strcmp(probe, "accept-denied") ||
                !strcmp(probe, "server") || !strcmp(probe, "datagram") ||
                !strcmp(probe, "io") || !strcmp(probe, "options") ||
                !strcmp(probe, "netns") || !strcmp(probe, "exec") ||
                !strcmp(probe, "close") || !strcmp(probe, "early-close"));
        snprintf(cmdline, sizeof(cmdline), "console=hvc0 rdinit=/usr/bin/kwsock-test KW_TEST_IOS_HOST=1 %s-- %s",
                 !strcmp(probe, "early-close") ? "kwsock.test_close=1 " : "", probe);
        cfg.cmdline = cmdline;
    }
    if (!strcmp(mode, "off"))
        cfg.flags |= UK_CFG_FLAG_NO_PAGE_REPORTING;
    reject_bad_config(cfg);
    if (getenv("LIFECYCLE") && mib == 512) {
        unsetenv("LIFECYCLE");
        lifecycle(cfg);
    }
    char error[256];
    uk_vm_t *vm = probe || !strcmp(test, "syscall") ?
        registered_vm(&cfg, error, sizeof(error), probe) : uk_create(&cfg, error, sizeof(error));
    if (!vm)
        fprintf(stderr, "uk_create failed %s\n", error);
    REQUIRE(vm);
    REQUIRE(!vm->bpf_pool);
    c.base = uk_arena_retain(vm, &c.size, &c.rw);
    memset(&peer, 0, sizeof(peer));
    peer.vm = vm;
    peer.base = c.base;
    peer.size = c.size;
    peer.rw = c.rw;
    printf("VM ram=%u cpus=%u test=%s base=%p residue=%lu\n", mib, cfg.nr_cpus, test,
           c.base, (uintptr_t)c.base % 65536);
    boundaries(vm, &c);
    uk_arena_t *a = vm->arena;
    if (pressure) {
        if (a->report_start)
            bad_reports(vm);
        a->observe = !strcmp(mode, "observe");
        a->inject = !strcmp(mode, "partial") ? 1 : !strcmp(mode, "lost") ? 2 : 0;
        printf("REPORT %s\n", mode);
    }
    int sent = 0;
    for (;;) {
        uk_exit_t e = uk_resume(vm);
        if (e.kind == UK_EXIT_ERROR && a->inject == 2) {
            REQUIRE(e.exit_code == -EFAULT && a->mapping_lost && a->injected);
            puts("PASS lost mapping stopped VM");
            break;
        }
        if (e.kind == UK_EXIT_HALT) {
            printf("halt=%d\n", e.exit_code);
            REQUIRE(!e.exit_code && strstr(c.log, "canary OK") && !strstr(c.log, "FAIL "));
            REQUIRE(cfg.nr_cpus == 1 || strstr(c.log, cfg.nr_cpus == 4 ? "Brought up 1 node, 4 CPUs" :
                                                                         "Brought up 1 node, 2 CPUs"));
            REQUIRE(!pressure || strstr(c.log, "MEMORY_OK"));
            REQUIRE(!ebpf || (strstr(c.log, "BPF code pool disabled OK") &&
                              strstr(c.log, "ok   ebpf JIT policy") &&
                              strstr(c.log, "ok   ebpf interpreter") &&
                              strstr(c.log, "ok   ebpf ring buffer") && strstr(c.log, "ok   seccomp:")));
            if (tutorial) {
                REQUIRE(!vm->bpf_pool && !peer.bad && !peer.count && peer.received == 30 && !peer.sent &&
                        strstr(c.log, "PASS xdp-tutorial advanced03"));
            } else if (xsk) {
                REQUIRE(!vm->bpf_pool && xsk_peer_ok() && strstr(c.log, "ok   AF_XDP"));
            } else if (xdp) {
                REQUIRE(!vm->bpf_pool && xdp_peer_ok(original) && (original || strstr(c.log, "ok   BPF hooks")) &&
                        strstr(c.log, "ok   kwnet XDP"));
            }
            REQUIRE(pressure || probe || tutorial || (smp || ebpf || xdp || xsk ? strstr(c.log, "kwtest: 0 failure(s)") != NULL :
                    abi ? strstr(c.log, "abitest: 0 failure(s)") != NULL :
                    sent && strstr(c.log, "aarch64") && strstr(c.log, "PIPE_OK") &&
                    strstr(c.log, "child=42")));
            break;
        }
        REQUIRE(e.kind == UK_EXIT_IDLE || e.kind == UK_EXIT_YIELD);
        const char *reply = probe ? kwsock_ack(c.log, e.kind == UK_EXIT_IDLE) : NULL;
        if (reply)
            c.input = reply;
        if (!probe && !smp && !abi && !ebpf && !xdp && !xsk && !tutorial && !sent && strstr(c.log, " # ")) {
            c.input = "uname -m; echo pipe_ok | tr a-z A-Z; sh -c 'echo child=$((6*7))'; poweroff\n";
            if (pressure)
                c.input = !strcmp(test, "cluster") ? "/pressure cluster; poweroff\n" :
                                                    "/pressure scatter; poweroff\n";
            sent = 1;
        }
        if (*c.input)
            uk_raise_irq_mask(vm, 1U << 1);
        else if (e.kind == UK_EXIT_IDLE && e.timeout_ns)
            dispatch_semaphore_wait(c.wake, e.timeout_ns < 0 ? DISPATCH_TIME_FOREVER :
                                    dispatch_time(DISPATCH_TIME_NOW, e.timeout_ns));
    }
    printf("STATS batches=%llu bytes=%llu ns=%llu injected=%d\n",
           a->batches, a->remapped, a->report_ns, a->injected);
    if (pressure && a->inject != 2) {
        REQUIRE(a->report_start ? a->batches > 1 : !a->batches);
        REQUIRE((a->observe || !a->report_start) ? !a->remapped : a->remapped);
        REQUIRE(!a->inject || a->injected);
    }
    c.base[c.size - 1] = 0xa5;
    uk_destroy(vm);
    if (probe)
        kwsock_verify(c.log, cfg.nr_cpus);
    REQUIRE(c.base[c.size - 1] == 0xa5);
    uk_arena_release(c.base);
    dispatch_release(c.wake);
    printf("PASS %s\n", test);
}
