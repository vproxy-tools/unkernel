/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UK_TEST_QUEUE_STATS_H
#define UK_TEST_QUEUE_STATS_H

#include "kwxdp.h"

struct queue_stats {
    uint64_t polls, wrong_cpu, received, sent, short_tx, rx_drops, tx_drops;
    uint64_t pass, drop, aborted, tx, redirect, err, xmit, xmit_err;
    uint64_t direct, ring, xdp_frames, ring_full;
};

static int read_stats(const char *dev, unsigned queues, struct queue_stats *out)
{
    struct {
        uint32_t cmd, n;
        struct queue_stats stats[16];
    } buf = { .cmd = 0x1d };
    struct ifreq ifr = { .ifr_data = (void *)&buf };
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev);
    CHECK(!ioctl(control, 0x8946, &ifr));
    CHECK(buf.n >= queues * sizeof(*out) / 8 && buf.n <= sizeof(buf.stats) / 8);
    memcpy(out, buf.stats, queues * sizeof(*out));
    return 0;
}
#endif
