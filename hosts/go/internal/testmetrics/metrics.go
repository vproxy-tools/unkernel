// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

// Package testmetrics samples host resources for the VM lifecycle tests.
package testmetrics

type Metrics struct {
	Handles    uint32
	Threads    int
	PrivateMiB float64
	WorkingMiB float64
}
