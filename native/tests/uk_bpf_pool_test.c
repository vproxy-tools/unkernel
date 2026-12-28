/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "FAIL BPF pool line %d: %s\n", __LINE__, #x); \
    exit(1); \
} } while (0)

enum { NONE, RW, RX, OTHER, UNMAPPED };

static int permissions(uint64_t address)
{
#ifdef _WIN32
    MEMORY_BASIC_INFORMATION m;
    CHECK(VirtualQuery((void *)(uintptr_t)address, &m, sizeof(m)) == sizeof(m));
    if (m.State == MEM_FREE)
        return UNMAPPED;
    if (m.State == MEM_RESERVE || m.Protect == PAGE_NOACCESS)
        return NONE;
    return m.Protect == PAGE_READWRITE ? RW : m.Protect == PAGE_EXECUTE_READ ? RX : OTHER;
#elif defined(__APPLE__)
    mach_vm_address_t at = address;
    mach_vm_size_t size = 0;
    mach_port_t object = MACH_PORT_NULL;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    kern_return_t rc = mach_vm_region(mach_task_self(), &at, &size, VM_REGION_BASIC_INFO_64,
                                      (vm_region_info_t)&info, &count, &object);
    if (object != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), object);
    if (rc == KERN_INVALID_ADDRESS || at > address)
        return UNMAPPED;
    CHECK(rc == KERN_SUCCESS);
    if (info.protection == VM_PROT_NONE)
        return NONE;
    if (info.protection == (VM_PROT_READ | VM_PROT_WRITE))
        return RW;
    return info.protection == (VM_PROT_READ | VM_PROT_EXECUTE) ? RX : OTHER;
#else
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[512], prot[5];
    unsigned long long start, end;
    CHECK(maps);
    int result = UNMAPPED;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%llx-%llx %4s", &start, &end, prot) != 3 ||
            address < start || address >= end)
            continue;
        result = !strncmp(prot, "rw-", 3) ? RW : !strncmp(prot, "r-x", 3) ? RX :
                 !strncmp(prot, "---", 3) ? NONE : OTHER;
        break;
    }
    fclose(maps);
    return result;
#endif
}

static uk_vm_t *make_vm(const char *kernel, uint32_t flags)
{
    uk_config_t cfg = {0};
    cfg.abi_version = UK_PUBLIC_ABI_VERSION;
    cfg.kernel_path = kernel;
    cfg.nr_cpus = 1;
    cfg.memory_bytes = 128ULL << 20;
    cfg.flags = flags;
    char err[256];
    uk_vm_t *vm = uk_create(&cfg, err, sizeof(err));
    if (!vm)
        fprintf(stderr, "%s\n", err);
    CHECK(vm);
    return vm;
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    uk_vm_t *a = make_vm(argv[1], UK_CFG_FLAG_BPF_JIT);
    uk_vm_t *b = make_vm(argv[1], UK_CFG_FLAG_BPF_JIT);
    uk_vm_t *off = make_vm(argv[1], 0);
    struct uk_bpf_pool *pool = a->bpf_pool;
    CHECK(pool && b->bpf_pool && !off->bpf_pool);
    CHECK(uk_bpf_code(off->bpf_pool, UK_BPF_CODE_ALLOC, 0, 1) == -1);
    uk_destroy(off);
    uint64_t ram = (uintptr_t)a->arena->base;
    CHECK(uk_bpf_code(pool, UK_BPF_CODE_ALLOC, 0, 0) == -22);
    CHECK(uk_bpf_code(pool, UK_BPF_CODE_ALLOC, 0, UINT64_MAX) == -12);
    CHECK(uk_bpf_code(pool, UK_BPF_CODE_PUBLISH, ram + a->arena->rw_start, 1) == -22);
    int64_t p = uk_bpf_code(pool, UK_BPF_CODE_ALLOC, 0, UK_BPF_POOL_BYTES);
    CHECK(p > 0 && ram - (uint64_t)p == UK_BPF_POOL_BYTES);
    CHECK(permissions(p) == RW);
    CHECK(uk_bpf_code(pool, UK_BPF_CODE_ALLOC, 0, 1) == -12);
    CHECK(uk_bpf_code(pool, UK_BPF_CODE_FREE, p, UK_BPF_POOL_BYTES) == 0);
    CHECK(permissions(p) == NONE);

    const uint64_t bytes = 65537;
    for (int i = 0; i < 64; i++) {
        CHECK(uk_bpf_code(pool, UK_BPF_CODE_ALLOC, 0, bytes) == p);
        uint8_t *buf = (uint8_t *)(uintptr_t)p;
        CHECK(permissions(p) == RW && !buf[0] && !buf[bytes - 1]);
        buf[0] = buf[bytes - 1] = 42;
        CHECK(uk_bpf_code(b->bpf_pool, UK_BPF_CODE_FREE, p, bytes) == -22);
        CHECK(uk_bpf_code(b->bpf_pool, UK_BPF_CODE_PUBLISH, p, bytes) == -22);
        CHECK(uk_bpf_code(pool, UK_BPF_CODE_PUBLISH, p + 65536, bytes) == -22);
        CHECK(uk_bpf_code(pool, UK_BPF_CODE_PUBLISH, p, bytes - 1) == -22);
        CHECK(uk_bpf_code(pool, UK_BPF_CODE_PUBLISH, p, bytes) == 0);
        CHECK(permissions(p) == RX && permissions(p + bytes - 1) == RX);
        CHECK(uk_bpf_code(pool, UK_BPF_CODE_PUBLISH, p, bytes) == -22);
        int64_t other = uk_bpf_code(pool, UK_BPF_CODE_ALLOC, 0, 1);
        CHECK(other > p && permissions(other) == RW && permissions(p) == RX);
        CHECK(!uk_bpf_code(pool, UK_BPF_CODE_FREE, other, 1));
        CHECK(!uk_bpf_code(pool, UK_BPF_CODE_FREE, p, bytes));
        CHECK(permissions(p) == NONE);
        CHECK(uk_bpf_code(pool, UK_BPF_CODE_FREE, p, bytes) == -22);
    }
    CHECK(uk_bpf_code(pool, UK_BPF_CODE_ALLOC, 0, 1) == p);
    CHECK(!uk_bpf_code(pool, UK_BPF_CODE_PUBLISH, p, 1));
    uint8_t *held = uk_arena_retain(a, NULL, NULL);
    uk_destroy(a);
    CHECK(held && permissions(p) == NONE);
    uk_arena_release(held);
    CHECK(permissions(p) == UNMAPPED);
    uk_destroy(b);
    puts("PASS BPF pool W^X, quota, reuse, isolation and VM teardown");
    return 0;
}
