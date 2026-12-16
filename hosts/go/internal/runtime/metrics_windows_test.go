// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build windows

package runtime

import (
	"bytes"
	"runtime/pprof"
	"syscall"
	"testing"
	"unsafe"
)

type processMetrics struct {
	Handles    uint32
	Threads    int
	PrivateMiB float64
	WorkingMiB float64
}

type processMemoryCountersEx struct {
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

type threadEntry32 struct {
	Size           uint32
	Usage          uint32
	ThreadID       uint32
	OwnerProcessID uint32
	BasePri        int32
	DeltaPri       int32
	Flags          uint32
}

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	modPsapi                     = syscall.NewLazyDLL("psapi.dll")
	procGetCurrentProcess        = modKernel32.NewProc("GetCurrentProcess")
	procGetCurrentProcessId      = modKernel32.NewProc("GetCurrentProcessId")
	procGetProcessHandleCount    = modKernel32.NewProc("GetProcessHandleCount")
	procCreateToolhelp32Snapshot = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procThread32First            = modKernel32.NewProc("Thread32First")
	procThread32Next             = modKernel32.NewProc("Thread32Next")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
	procGetProcessMemoryInfo     = modPsapi.NewProc("GetProcessMemoryInfo")
)

func sampleProcessMetrics(t *testing.T) processMetrics {
	t.Helper()
	hProc, _, _ := procGetCurrentProcess.Call()
	pid, _, _ := procGetCurrentProcessId.Call()

	var handles uint32
	r, _, err := procGetProcessHandleCount.Call(hProc, uintptr(unsafe.Pointer(&handles)))
	if r == 0 {
		t.Fatalf("GetProcessHandleCount failed: %v", err)
	}

	var pmc processMemoryCountersEx
	pmc.CB = uint32(unsafe.Sizeof(pmc))
	r, _, err = procGetProcessMemoryInfo.Call(hProc, uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.CB))
	if r == 0 {
		t.Fatalf("GetProcessMemoryInfo failed: %v", err)
	}

	const th32csSnapThread = 0x00000004
	snap, _, err := procCreateToolhelp32Snapshot.Call(th32csSnapThread, 0)
	if snap == ^uintptr(0) {
		t.Fatalf("CreateToolhelp32Snapshot failed: %v", err)
	}
	defer procCloseHandle.Call(snap)

	var te threadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	threads := 0
	r, _, _ = procThread32First.Call(snap, uintptr(unsafe.Pointer(&te)))
	for r != 0 {
		if te.OwnerProcessID == uint32(pid) {
			threads++
		}
		te.Size = uint32(unsafe.Sizeof(te))
		r, _, _ = procThread32Next.Call(snap, uintptr(unsafe.Pointer(&te)))
	}

	return processMetrics{
		Handles:    handles,
		Threads:    threads,
		PrivateMiB: float64(pmc.PrivateUsage) / (1024 * 1024),
		WorkingMiB: float64(pmc.WorkingSetSize) / (1024 * 1024),
	}
}

func dumpGoroutines(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 2)
		t.Logf("Goroutine profile dump:\n%s", buf.String())
	}
}
