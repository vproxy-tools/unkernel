// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include "vm.h"
#include "dpdk.h"
#include "control.h"
#include <dirent.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>
#include <rte_eal.h>
#include <rte_lcore.h>

struct uk_dpdk_vm {
    uk_dpdk_config_t config;
    struct uk_dpdk_fabric *ports;
    cpu_set_t management;
    pthread_mutex_t lock;
    pthread_cond_t idle;
    unsigned main, registered;
    bool ready, closing;
    bool active[16];
    pid_t tids[16];
};

static atomic_bool claimed;

int uk_dpdk_is_worker(const uk_vcpu_t *vc)
{
    return vc->vm->dpdk && (vc->vm->dpdk->config.workers & (1ULL << vc->cpu_id));
}

/* The launcher has already restricted the process. Reject unrelated
 * threads that still have permission to run on a reserved CPU. */
static int check_threads(struct uk_dpdk_vm *d)
{
    DIR *tasks = opendir("/proc/self/task");
    if (!tasks)
        return -errno;
    int ret = 0;
    struct dirent *entry;
    while ((entry = readdir(tasks))) {
        pid_t tid = atoi(entry->d_name);
        if (!tid)
            continue;
        cpu_set_t mask, outside;
        if (sched_getaffinity(tid, sizeof(mask), &mask)) {
            if (errno == ESRCH)
                continue;
            ret = -errno;
            break;
        }
        CPU_OR(&outside, &mask, &d->management);
        if (CPU_EQUAL(&outside, &d->management))
            continue;
        unsigned i;
        for (i = 0; i < RTE_DIM(d->tids); ++i)
            if (d->tids[i] == tid && CPU_COUNT(&mask) == 1 &&
                CPU_ISSET(d->config.host_cpu[i], &mask))
                break;
        if (i == RTE_DIM(d->tids)) {
            fprintf(stderr, "DPDK: tid=%d outside management CPU set\n", tid);
            ret = -EINVAL;
            break;
        }
    }
    closedir(tasks);
    return ret;
}

int uk_dpdk_prepare(uk_vm_t *vm, uk_config_t *cfg, char *err, uint64_t cap)
{
    uk_dpdk_config_t resolved = *cfg->dpdk;
    uk_dpdk_config_t *c = &resolved;
    if (vm->nr_cpus > RTE_DIM(c->host_cpu) || !c->ports ||
        c->ports > RTE_DIM(c->port_workers) || c->dma > 2 ||
        !(cfg->flags & UK_CFG_FLAG_C_IDLE_WAIT)) {
        uk_set_err(err, cap, "invalid DPDK topology or missing C idle wait");
        return -1;
    }
    uint64_t workers = 0;
    for (unsigned i = 0; i < RTE_DIM(c->port_workers); ++i) {
        uint64_t fallback = c->port_workers[i] ? c->port_workers[i] : c->workers;
        if (i < c->ports) {
            if (!c->rx_workers[i])
                c->rx_workers[i] = fallback;
            if (!c->tx_workers[i])
                c->tx_workers[i] = fallback;
        }
        uint64_t mask = c->rx_workers[i] | c->tx_workers[i];
        if ((i < c->ports && (!c->rx_workers[i] || !c->tx_workers[i])) ||
            (i >= c->ports && (mask || c->port_workers[i])) ||
            ((mask | c->port_workers[i]) & 1) ||
            ((mask | c->port_workers[i]) >> vm->nr_cpus)) {
            uk_set_err(err, cap, "invalid DPDK worker mask for port %u", i);
            return -1;
        }
        c->port_workers[i] = mask;
        workers |= mask;
    }
    if (c->workers && c->workers != workers) {
        uk_set_err(err, cap, "DPDK workers must equal the union of port masks");
        return -1;
    }
    c->workers = workers;
    cpu_set_t all, management;
    CPU_ZERO(&all);
    CPU_ZERO(&management);
    for (unsigned i = 0; i < vm->nr_cpus; ++i) {
        unsigned cpu = c->host_cpu[i];
        if (cpu >= CPU_SETSIZE || CPU_ISSET(cpu, &all)) {
            uk_set_err(err, cap, "invalid or duplicate DPDK host CPU %u", cpu);
            return -1;
        }
        CPU_SET(cpu, &all);
        if (!(c->workers & (1ULL << i)))
            CPU_SET(cpu, &management);
    }
    struct uk_dpdk_vm *d = calloc(1, sizeof(*d));
    if (!d) {
        uk_set_err(err, cap, "allocating DPDK state failed");
        return -1;
    }
    d->config = *c;
    d->management = management;
    d->main = __builtin_ctzll(c->workers);
    if (check_threads(d)) {
        uk_set_err(err, cap, "restrict process affinity to DPDK management CPUs before launch");
        free(d);
        return -1;
    }
    if (atomic_exchange(&claimed, true)) {
        uk_set_err(err, cap, "DPDK permits only one EAL instance per process");
        free(d);
        return -1;
    }
    pthread_mutex_init(&d->lock, NULL);
    pthread_cond_init(&d->idle, NULL);
    vm->dpdk = d;
    cfg->dpdk = &d->config;
    return 0;
}

void uk_dpdk_free(uk_vm_t *vm)
{
    struct uk_dpdk_vm *d = vm->dpdk;
    if (!d)
        return;
    if (!d->tids[d->main])
        atomic_store(&claimed, false);
    pthread_cond_destroy(&d->idle);
    pthread_mutex_destroy(&d->lock);
    free(d);
}

static int pin(unsigned cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) ? -errno : 0;
}

int uk_dpdk_pin_control(uk_vm_t *vm, cpu_set_t *saved)
{
    struct uk_dpdk_vm *d = vm->dpdk;
    if (sched_getaffinity(0, sizeof(*saved), saved) || pin(d->config.host_cpu[0]))
        return -1;
    if (!d->tids[0]) {
        d->tids[0] = gettid();
        fprintf(stderr, "DPDK vcpu=0 tid=%d cpu=%u role=control\n",
                d->tids[0], d->config.host_cpu[0]);
    }
    return 0;
}

int uk_dpdk_enter(uk_vcpu_t *vc)
{
    struct uk_dpdk_vm *d = vc->vm->dpdk;
    unsigned i = vc->cpu_id, cpu = d->config.host_cpu[i];
    bool worker = uk_dpdk_is_worker(vc);
    char name[16];
    snprintf(name, sizeof(name), "uk-vcpu%u", i % 16);
    pthread_setname_np(pthread_self(), name);
    pthread_mutex_lock(&d->lock);
    int ret;
    d->tids[i] = gettid();
    if (!worker) {
        ret = pin(cpu);
    } else if (i == d->main) {
        unsigned queues = 0;
        for (unsigned p = 0; p < d->config.ports; ++p)
            queues += RTE_MAX(__builtin_popcountll(d->config.rx_workers[p]),
                              __builtin_popcountll(d->config.tx_workers[p]));
        ret = uk_dpdk_main_start(cpu, &d->management, queues);
        d->ready = !ret;
        if (!ret)
            ret = uk_dpdk_start_ports(&d->ports, &d->config, &d->management, vc->vm->arena);
    } else {
        ret = d->ready && !d->closing ? uk_dpdk_worker_start(cpu) : -ESHUTDOWN;
        if (!ret)
            ++d->registered;
    }
    d->active[i] = i == d->main ? d->ready : !ret;
    if (!ret)
        ret = check_threads(d);
    if (ret) {
        fprintf(stderr, "DPDK vcpu=%u cpu=%u startup failed: %s\n", i, cpu, strerror(-ret));
    } else {
        fprintf(stderr, "DPDK vcpu=%u tid=%d cpu=%u role=%s", i, d->tids[i], cpu,
                !worker ? "control" : i == d->main ? "main" : "registered");
        if (worker) {
            fprintf(stderr, " lcore=%u", rte_lcore_id());
            for (unsigned p = 0; p < d->config.ports; ++p) {
                uint64_t rx = d->config.rx_workers[p], tx = d->config.tx_workers[p];
                uint64_t bit = 1ULL << i;
                if (rx & bit)
                    fprintf(stderr, " dpdk%u_%squeue=%d", p, rx == tx ? "" : "rx_",
                            __builtin_popcountll(rx & (bit - 1)));
                if (rx != tx && (tx & bit))
                    fprintf(stderr, " dpdk%u_tx_queue=%d", p, __builtin_popcountll(tx & (bit - 1)));
            }
        }
        fputc('\n', stderr);
    }
    pthread_mutex_unlock(&d->lock);
    return ret;
}

void uk_dpdk_leave(uk_vcpu_t *vc)
{
    struct uk_dpdk_vm *d = vc->vm->dpdk;
    unsigned i = vc->cpu_id;
    if (!uk_dpdk_is_worker(vc) || !d->active[i])
        return;
    pthread_mutex_lock(&d->lock);
    if (i == d->main) {
        d->closing = true;
        while (d->registered)
            pthread_cond_wait(&d->idle, &d->lock);
        if (uk_dpdk_stop_ports(d->ports)) {
            uk_arena_ref(vc->vm->arena);
            fprintf(stderr, "DPDK drain failed, retaining arena and EAL until process exit\n");
        } else {
            d->ports = NULL;
            fprintf(stderr, "DPDK EAL cleanup=%d\n", rte_eal_cleanup());
        }
    } else {
        rte_thread_unregister();
        if (!--d->registered)
            pthread_cond_signal(&d->idle);
    }
    pthread_mutex_unlock(&d->lock);
}

int64_t uk_dpdk_call(uk_vcpu_t *vc, const struct uk_yield_req *req)
{
    struct uk_dpdk_vm *d = vc->vm->dpdk;
    if (!d)
        return -ENODEV;
    /* Main waits for every registered worker before destroying the ports.
     * Management vCPUs serialize link changes with that teardown. */
    if (req->basic.a0 == UK_DPDK_POLL || req->basic.a0 == UK_DPDK_TX) {
        if (!uk_dpdk_is_worker(vc) || !d->ports)
            return -EPERM;
        return uk_dpdk_exchange(d->ports, vc, req);
    }
    int64_t ret = uk_control_lock(&d->lock, 2);
    if (ret)
        return ret;
    ret = d->ports && !d->closing ? uk_dpdk_exchange(d->ports, vc, req) : -ENODEV;
    pthread_mutex_unlock(&d->lock);
    return ret;
}
