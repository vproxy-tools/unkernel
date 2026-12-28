/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "uk_device_ids.h"

/* One isolated, deterministic L2 peer for the desktop and phone runners.
 * 88b5 requests a burst. 88b6 is data, never looped back on transmit.
 */
static struct {
    uk_vm_t *vm;
    uint8_t *base;
    uint64_t size, rw;
    uint8_t packet[8192];
    unsigned count, length, sequence, fault, sent, received, bad, batch, ordinary;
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
        if (p[13] == 0xb5) {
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
        req->result = (int64_t)peer.length - (peer.fault == 3 && peer.sequence == 1);
        return 0;
    default:
        return -19;
    }
}

static int xdp_peer_ok(void)
{
    printf("XDP peer rx=%u tx=%u batch=%u ordinary=%u errors=%u pending=%u\n",
           peer.received, peer.sent, peer.batch, peer.ordinary, peer.bad, peer.count);
    return peer.received == 615 + 8 * 16 && peer.sent == 12 + 4 * 16 &&
           peer.batch == 64 && peer.ordinary == 128 && !peer.bad && !peer.count;
}
