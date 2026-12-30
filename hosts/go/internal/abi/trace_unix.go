// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix && (!linux || !uk_dpdk_trace)

package abi

func traceCallback() {}
