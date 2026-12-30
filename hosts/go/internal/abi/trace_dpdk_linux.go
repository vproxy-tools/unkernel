// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build uk_dpdk_trace

package abi

import (
	"sync"
	"sync/atomic"
	"syscall"
)

// CallbackThreads records all bridge callbacks, including notify.
// Compiled out entirely in regular builds.
var CallbackThreads sync.Map

func traceCallback() {
	tid := syscall.Gettid()
	v, ok := CallbackThreads.Load(tid)
	if !ok {
		v, _ = CallbackThreads.LoadOrStore(tid, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(1)
}
