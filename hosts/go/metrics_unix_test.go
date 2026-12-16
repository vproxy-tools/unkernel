// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package unkernel

import (
	"bufio"
	"bytes"
	"os"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
)

type procMetrics struct {
	Handles    uint32
	Threads    int
	PrivateMiB float64
}

func sampleProcMetrics(t *testing.T) procMetrics {
	t.Helper()
	var m procMetrics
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
		if rssAnonKB > 0 {
			m.PrivateMiB = float64(rssAnonKB) / 1024.0
		} else {
			m.PrivateMiB = float64(vmRSSKB) / 1024.0
		}
	}
	return m
}

func dumpGoroutineProfile(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 2)
		t.Logf("Goroutine profile:\n%s", buf.String())
	}
}
