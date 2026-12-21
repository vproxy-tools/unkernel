/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "internal.h"

enum uk_iocp_key { UK_IOCP_CONTROL = 1, UK_IOCP_AFD, UK_IOCP_FILE };

struct uk_iocp {
    HANDLE port, thread;
    volatile LONG wake, failure, stopping, final;
    bool interrupted;
};

int uk_iocp_associate(struct host_context *ctx, HANDLE handle, enum uk_iocp_key key);
int uk_iocp_wake(struct host_context *ctx);
void uk_iocp_stop(struct host_context *ctx);
void uk_iocp_join(struct host_context *ctx);
bool uk_iocp_destroy(struct host_context *ctx);
bool uk_iocp_file_packet(struct file_queue *q, const OVERLAPPED_ENTRY *entry);
