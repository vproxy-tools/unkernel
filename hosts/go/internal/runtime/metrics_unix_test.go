// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package runtime

import (
	"bufio"
	"bytes"
	"os"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
)

type processMetrics struct {
	Handles    uint32
	Threads    int
	PrivateMiB float64
	WorkingMiB float64
}

func sampleProcessMetrics(t *testing.T) processMetrics {
	t.Helper()
	var m processMetrics
	if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
		m.Handles = uint32(len(entries))
	}
	if entries, err := os.ReadDir("/proc/self/task"); err == nil {
		m.Threads = len(entries)
	}
	if f, err := os.Open("/proc/self/status"); err == nil {
		defer f.Close()
		var rssAnonKB, vmRSSKB uint64
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "RssAnon:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					rssAnonKB, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			} else if strings.HasPrefix(line, "VmRSS:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					vmRSSKB, _ = strconv.ParseUint(fields[1], 10, 64)
				}
			}
		}
		m.WorkingMiB = float64(vmRSSKB) / 1024.0
		if rssAnonKB > 0 {
			m.PrivateMiB = float64(rssAnonKB) / 1024.0
		} else {
			m.PrivateMiB = m.WorkingMiB
		}
	}
	return m
}

func dumpGoroutines(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 2)
		t.Logf("Goroutine profile dump:\n%s", buf.String())
	}
}
