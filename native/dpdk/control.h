// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#pragma once
#include <errno.h>
#include <pthread.h>
#include <time.h>

/* A control request can time out before modifying state. Teardown must
 * still join every owner and must never abandon a partially stopped port. */
static inline int uk_control_lock(pthread_mutex_t *lock, unsigned seconds)
{
    struct timespec until;
    if (clock_gettime(CLOCK_REALTIME, &until))
        return -errno;
    until.tv_sec += seconds;
    return -pthread_mutex_timedlock(lock, &until);
}
