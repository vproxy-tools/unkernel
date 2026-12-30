// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include "unkernel.h"
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static pthread_barrier_t gate;

static void pin(unsigned cpu)
{
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    if (sched_setaffinity(0, sizeof(mask), &mask)) {
        perror("pin");
        exit(1);
    }
}

/* Simulate an auxiliary thread launched with the wrong affinity after
 * uk_create but before the main lcore completes EAL startup. */
static void *unexpected(void *unused)
{
    (void)unused;
    pin(1);
    pthread_barrier_wait(&gate);
    pthread_barrier_wait(&gate);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    pin(0);
    int extra = !strcmp(argv[3], "extra");
    uk_dpdk_config_t dpdk = { .workers = 2, .host_cpu = {0, 1}, .ports = 1 };
    if (!extra) {
        long cpus = sysconf(_SC_NPROCESSORS_CONF);
        if (cpus < 2 || cpus >= CPU_SETSIZE)
            return 2;
        dpdk.host_cpu[1] = cpus;
    }
    uk_config_t cfg = {
        .abi_version = UK_PUBLIC_ABI_VERSION, .nr_cpus = 2,
        .memory_bytes = 512ULL << 20, .flags = UK_CFG_FLAG_C_IDLE_WAIT,
        .kernel_path = argv[1], .initrd_path = argv[2],
        .cmdline = "console=hvc0 isolcpus=domain,1 rdinit=/init", .dpdk = &dpdk,
    };
    char error[256];
    /* The public C API must reject bad masks without relying on Go. */
    const uint64_t invalid[][2] = {{1, 0}, {4, 0}, {2, 2}};
    uint64_t *sets[] = {dpdk.port_workers, dpdk.rx_workers, dpdk.tx_workers};
    for (unsigned s = 0; s < sizeof(sets) / sizeof(sets[0]); s++) {
        for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            memcpy(sets[s], invalid[i], sizeof(invalid[i]));
            if (uk_create(&cfg, error, sizeof(error)) || !strstr(error, "worker mask"))
                return 1;
        }
        memset(sets[s], 0, sizeof(dpdk.port_workers));
    }
    if (extra) {
        dpdk.workers = 0;
        dpdk.rx_workers[0] = dpdk.tx_workers[0] = 2;
    }
    uk_vm_t *vm = uk_create(&cfg, error, sizeof(error));
    if (!vm) {
        fprintf(stderr, "unexpected create failure: %s\n", error);
        return 1;
    }
    pthread_t auxiliary;
    if (extra) {
        if (pthread_barrier_init(&gate, NULL, 2) ||
            pthread_create(&auxiliary, NULL, unexpected, NULL))
            return 1;
        pthread_barrier_wait(&gate);
    }
    uk_exit_t event;
    do {
        event = uk_resume(vm);
    } while (event.kind == UK_EXIT_YIELD || event.kind == UK_EXIT_IDLE);
    if (extra) {
        pthread_barrier_wait(&gate);
        pthread_join(auxiliary, NULL);
        pthread_barrier_destroy(&gate);
    }
    uk_destroy(vm);
    if (event.kind != UK_EXIT_HALT || event.exit_code != 253)
        return 1;
    printf("PASS rejected %s\n", extra ? "auxiliary thread on worker" : "unavailable host CPU");
    return 0;
}
