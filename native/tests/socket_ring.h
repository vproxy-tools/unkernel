/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

/* Direct backend probes start one provider or monitor at a time. There
 * can be no other event until the probe issues its next operation. */
static void expect_init(struct uk_socket_ring *ring)
{
    struct uk_ring_state *s = &ring->state;
    uint32_t head = uk_a_load_acq_u32(&s->head);
    CHECK(uk_a_load_acq_u32(&s->tail) == head + 1);
    CHECK(ring->entries[head % UK_RING_CAPACITY].kind == UK_HOST_SOCKET_EVENT_INIT);
    uk_a_store_rel_u32(&s->head, head + 1);
    CHECK(!uk_a_or_u32(&s->armed, 1));
    CHECK(!uk_a_load_acq_u32(&s->waiting) && uk_a_load_acq_u32(&s->tail) == head + 1);
}
