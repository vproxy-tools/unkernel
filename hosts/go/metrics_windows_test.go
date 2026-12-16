// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build windows

package unkernel

import (
	"bytes"
	"runtime/pprof"
	"syscall"
	"testing"
	"unsafe"
)

type procMetrics struct {
	Handles    uint32
	Threads    int
	PrivateMiB float64
}

type pmcEx struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

type thEntry32 struct {
	Size           uint32
	Usage          uint32
	ThreadID       uint32
	OwnerProcessID uint32
	BasePri        int32
	DeltaPri       int32
	Flags          uint32
}

var (
	mK32        = syscall.NewLazyDLL("kernel32.dll")
	mPsapi      = syscall.NewLazyDLL("psapi.dll")
	pCurProc    = mK32.NewProc("GetCurrentProcess")
	pCurPID     = mK32.NewProc("GetCurrentProcessId")
	pHandleCnt  = mK32.NewProc("GetProcessHandleCount")
	pSnap       = mK32.NewProc("CreateToolhelp32Snapshot")
	pThFirst    = mK32.NewProc("Thread32First")
	pThNext     = mK32.NewProc("Thread32Next")
	pCloseH     = mK32.NewProc("CloseHandle")
	pProcMemInf = mPsapi.NewProc("GetProcessMemoryInfo")
)

func sampleProcMetrics(t *testing.T) procMetrics {
	t.Helper()
	hProc, _, _ := pCurProc.Call()
	pid, _, _ := pCurPID.Call()

	var handles uint32
	if r, _, err := pHandleCnt.Call(hProc, uintptr(unsafe.Pointer(&handles))); r == 0 {
		t.Fatalf("GetProcessHandleCount: %v", err)
	}
	var pmc pmcEx
	pmc.CB = uint32(unsafe.Sizeof(pmc))
	if r, _, err := pProcMemInf.Call(hProc, uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.CB)); r == 0 {
		t.Fatalf("GetProcessMemoryInfo: %v", err)
	}

	snap, _, err := pSnap.Call(0x00000004, 0)
	if snap == ^uintptr(0) {
		t.Fatalf("CreateToolhelp32Snapshot: %v", err)
	}
	defer pCloseH.Call(snap)

	var te thEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	threads := 0
	r, _, _ := pThFirst.Call(snap, uintptr(unsafe.Pointer(&te)))
	for r != 0 {
		if te.OwnerProcessID == uint32(pid) {
			threads++
		}
		te.Size = uint32(unsafe.Sizeof(te))
		r, _, _ = pThNext.Call(snap, uintptr(unsafe.Pointer(&te)))
	}

	return procMetrics{
		Handles:    handles,
		Threads:    threads,
		PrivateMiB: float64(pmc.PrivateUsage) / (1024 * 1024),
	}
}

func dumpGoroutineProfile(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 2)
		t.Logf("Goroutine profile:\n%s", buf.String())
	}
}
