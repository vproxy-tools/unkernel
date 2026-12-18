// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package unkernel

import (
	"bytes"
	"runtime/pprof"
	"testing"

	"unkernel-host/internal/testmetrics"
)

func sampleProcMetrics(t *testing.T) testmetrics.Metrics {
	t.Helper()
	return testmetrics.Sample(t)
}

func dumpGoroutineProfile(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 2)
		t.Logf("Goroutine profile:\n%s", buf.String())
	}
}
