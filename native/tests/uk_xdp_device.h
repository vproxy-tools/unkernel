/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "uk_device_ids.h"
#include "../memory/bpf_pool.h"
#ifndef _WIN32
#include <sys/resource.h>
#endif

/* Windows process times often do not tick during a single burst.
 * Keep cycles in their native units rather than assuming a clock rate. */
#ifdef _WIN32
#define XDP_CPU_UNIT "cpu_cycles"
#else
#define XDP_CPU_UNIT "cpu_us"
#endif
static uint64_t xdp_cpu(void)
{
#ifdef _WIN32
    ULONG64 cycles;
    return QueryProcessCycleTime(GetCurrentProcess(), &cycles) ? cycles : 0;
#else
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru))
        return 0;
    return (uint64_t)(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000000 +
           ru.ru_utime.tv_usec + ru.ru_stime.tv_usec;
#endif
}

static size_t xdp_pool_bytes(uk_vm_t *vm)
{
    struct uk_bpf_pool *pool = vm->bpf_pool;
    if (!pool)
        return 0;
    size_t used = 0;
    uk_mutex_lock(&pool->lock);
    for (size_t i = 0; i < UK_BPF_POOL_BYTES / pool->page; i++) {
        size_t n = pool->block[i].bytes;
        used += ((n + pool->page - 1) / pool->page) * pool->page;
    }
    uk_mutex_unlock(&pool->lock);
    return used;
}


/* One isolated, deterministic L2 peer for the desktop and phone runners.
 * 88b5 requests a burst. 88b6 is data, never looped back on transmit.
 */
static struct {
    uk_vm_t *vm;
    uint8_t *base;
    uint64_t size, rw;
    uint8_t packet[8192];
    uint64_t cpu, copied, begin;
    unsigned samples;
    unsigned count, length, sequence, fault, sent, received, bad, batch, ordinary, xsk;
} peer;

static int32_t xdp_device(void *ud, uk_device_req_t *req)
{
    static const uint8_t mac[6] = {2, 0, 0, 0, 0, 1};
    uint64_t off = req->args[0], n = req->args[1];
    (void)ud;
    if (req->device_id != UK_DEV_NET)
        return -19;
    if (req->op_id == UK_OP_NET_NET_RX_LEN) {
        req->result = peer.count ? peer.length : 0;
        return 0;
    }
    if (req->op_id == UK_OP_NET_NET_INIT)
        n = sizeof(mac);
    if (n && (off < peer.rw || off > peer.size || n > peer.size - off))
        return -14;
    uint8_t *p = peer.base + off;
    switch (req->op_id) {
    case UK_OP_NET_NET_INIT:
        memcpy(p, mac, sizeof(mac));
        req->result = 0;
        return 0;
    case UK_OP_NET_NET_SEND:
        req->result = (int64_t)n;
        if (n < 22 || p[12] != 0x88)
            return 0;
        if (p[13] == 0xb9) {
            if (!p[15]) {
                peer.begin = peer.copied;
                peer.cpu = xdp_cpu();
            } else {
                uint64_t elapsed = xdp_cpu() - peer.cpu;
                size_t used = xdp_pool_bytes(peer.vm);
                printf("XDP host mode=%u " XDP_CPU_UNIT "=%llu rx_copy=%llu pool_bytes=%zu\n",
                       p[14], (unsigned long long)elapsed, (unsigned long long)(peer.copied - peer.begin), used);
                if (peer.copied - peer.begin != 65536 || peer.samples++ != p[14] ||
                    (p[14] && peer.vm->bpf_pool && !used))
                    peer.bad++;
            }
        } else if (p[13] == 0xb5) {
            if (peer.count || n > sizeof(peer.packet)) {
                peer.bad++;
                return -22;
            }
            memset(peer.packet, 0, sizeof(peer.packet));
            memcpy(peer.packet, p, (size_t)n);
            memcpy(peer.packet, mac, 6);
            peer.packet[11] = 2;
            peer.packet[13] = 0xb6;
            peer.count = p[14];
            peer.length = p[15] * 256U + p[16];
            peer.sequence = 0;
            peer.fault = p[17];
            if (peer.fault == 4 && n > 22)
                memcpy(peer.packet, p + 22, (size_t)n - 22);
            if (!peer.length || peer.length > sizeof(peer.packet)) {
                peer.bad++;
                return -22;
            }
            uk_raise_irq_mask(peer.vm, 1U << 2);
        } else if (p[13] == 0xbb) {
            static const uint8_t hdr[] = {2,0,0,0,0,2, 2,0,0,0,0,1};
            if (n != 64 + peer.xsk || memcmp(p, hdr, sizeof(hdr)))
                peer.bad++;
            for (size_t i = 14; i < n; i++)
                if (p[i] != (uint8_t)(peer.xsk + i))
                    peer.bad++;
            peer.xsk++;
        } else if (p[13] == 0xb8) {
            if (p[14] != peer.ordinary++)
                peer.bad++;
        } else if (p[13] == 0xb7) {
            if (p[14] != peer.batch++)
                peer.bad++;
        } else if (p[13] == 0xb6) {
            peer.sent++;
            if (p[17] == 1)
                req->result--;
            if (p[17] == 2)
                req->result = -5;
            if (p[18] == 0x54 && (p[5] != 2 || p[11] != 1 || p[19] != 0x7a))
                peer.bad++;
            if (p[18] == 38 && (peer.sent < 5 || p[20] != peer.sent - 5))
                peer.bad++;
            if (p[18] == 60 && (peer.sent < 13 || p[20] != (peer.sent - 13) % 16))
                peer.bad++;
        }
        return 0;
    case UK_OP_NET_NET_RECV:
        if (!peer.count)
            return -11;
        if (peer.fault != 4)
            peer.packet[20] = (uint8_t)peer.sequence;
        peer.sequence++;
        if (n)
            memcpy(p, peer.packet, n < peer.length ? (size_t)n : peer.length);
        peer.count--;
        peer.received++;
        peer.copied += n < peer.length ? n : peer.length;
        req->result = (int64_t)peer.length - (peer.fault == 3 && peer.sequence == 1);
        return 0;
    default:
        return -19;
    }
}

static int xsk_peer_ok(void)
{
    printf("XSK peer rx=%u tx=%u errors=%u pending=%u\n", peer.received, peer.xsk, peer.bad, peer.count);
    return peer.received == 112 && peer.xsk == 90 && !peer.bad && !peer.count && !peer.sent;
}

static int xdp_peer_ok(int original)
{
    printf("XDP peer rx=%u tx=%u batch=%u ordinary=%u errors=%u pending=%u\n",
           peer.received, peer.sent, peer.batch, peer.ordinary, peer.bad, peer.count);
    if (original)
        return peer.samples == 1 && peer.received == 1024 && !peer.sent && !peer.bad && !peer.count;
    return peer.samples == 7 && peer.received == 743 + 2 + 5 + 7 * 1024 && peer.sent == 76 + 1024 &&
           peer.batch == 64 && peer.ordinary == 128 && !peer.bad && !peer.count;
}
