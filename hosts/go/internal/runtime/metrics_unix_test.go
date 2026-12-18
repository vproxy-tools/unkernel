// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package runtime

import (
	"bytes"
	"runtime/pprof"
	"testing"

	"unkernel-host/internal/testmetrics"
)

func sampleProcessMetrics(t *testing.T) testmetrics.Metrics {
	t.Helper()
	return testmetrics.Sample(t)
}

func dumpGoroutines(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 2)
		t.Logf("Goroutine profile dump:\n%s", buf.String())
	}
}
