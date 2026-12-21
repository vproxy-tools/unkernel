/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include "../internal.h"

/* Called only by the IOCP consumer. Returns outstanding AFD packet count. */
unsigned uk_afd_batch(struct host_context *ctx, OVERLAPPED_ENTRY *packets, ULONG n,
                      bool stopping, DWORD failure);
/* Caller holds socket_lock until handing off cleanup. */
bool uk_afd_pending(struct host_context *ctx);
