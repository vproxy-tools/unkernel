/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "tests/kwsock.h"
#include "uk_host_syscall.h"

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "isolation FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); abort(); \
} } while (0)
#include "tests/test_event.h"

static uint64_t now_ms(void)
{
    return clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1000000;
}

extern void check_socket_resume(void);
#include "tests/isolation.h"

void check_isolation(const char *kernel, const char *initrd, unsigned mib)
{
    uk_syscall_table_t table;
    CHECK(!uk_host_syscalls_init_all(&table));
    table.file = NULL;
    CHECK(table.socket && table.socket->create == uk_host_socket_create);
    sockets.inspect = uk_host_socket_inspect;
    sockets.monitor = uk_host_socket_monitor;
    sockets.starts = uk_host_socket_starts;
    puts("BUILTIN host syscalls");
    uk_config_t cfg = { .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = 1,
                        .memory_bytes = (uint64_t)mib << 20, .kernel_path = kernel,
                        .initrd_path = initrd, .flags = UK_CFG_FLAG_NO_PAGE_REPORTING };
    iso_run(cfg, table, uk_host_socket_contexts);
}
