// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package abi

import (
	"testing"
	"unsafe"
)

func TestABILayout(t *testing.T) {
	if got := unsafe.Sizeof(Exit{}); got != 16 {
		t.Fatalf("sizeof(Exit) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(Exit{}.ExitCode); got != 4 {
		t.Fatalf("offsetof(Exit.ExitCode) = %d, want 4", got)
	}
	if got := unsafe.Offsetof(Exit{}.TimeoutNS); got != 8 {
		t.Fatalf("offsetof(Exit.TimeoutNS) = %d, want 8", got)
	}

	if got := unsafe.Sizeof(DeviceReq{}); got != 88 {
		t.Fatalf("sizeof(DeviceReq) = %d, want 88", got)
	}
	if got := unsafe.Offsetof(DeviceReq{}.Args); got != 16 {
		t.Fatalf("offsetof(DeviceReq.Args) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(DeviceReq{}.Result); got != 80 {
		t.Fatalf("offsetof(DeviceReq.Result) = %d, want 80", got)
	}

	if got := unsafe.Sizeof(HostOps{}); got != 80 {
		t.Fatalf("sizeof(HostOps) = %d, want 80", got)
	}
	if got := unsafe.Offsetof(HostOps{}.DeviceCall); got != 72 {
		t.Fatalf("offsetof(HostOps.DeviceCall) = %d, want 72", got)
	}

	if got := unsafe.Sizeof(Config{}); got != 96 {
		t.Fatalf("sizeof(Config) = %d, want 96", got)
	}
	if unsafe.Offsetof(Config{}.DPDK) != 88 || unsafe.Sizeof(DPDKConfig{}) != 96 ||
		unsafe.Offsetof(DPDKConfig{}.RXWorkers) != 64 || unsafe.Offsetof(DPDKConfig{}.TXWorkers) != 80 ||
		unsafe.Offsetof(DPDKConfig{}.PortWorkers) != 48 ||
		unsafe.Offsetof(DPDKConfig{}.Ports) != 40 || unsafe.Offsetof(DPDKConfig{}.DMA) != 44 {
		t.Fatal("DPDK config layout mismatch")
	}
	if got := unsafe.Offsetof(Config{}.Ops); got != 56 {
		t.Fatalf("offsetof(Config.Ops) = %d, want 56", got)
	}
	if got := unsafe.Offsetof(Config{}.Flags); got != 64 {
		t.Fatalf("offsetof(Config.Flags) = %d, want 64", got)
	}

	if DeviceOpCount != 63 {
		t.Fatalf("DeviceOpCount = %d, want 63", DeviceOpCount)
	}
	if DevBlk != 1 || DevNet != 2 || DevVsock != 3 || DevUSB != 12 {
		t.Fatalf("unexpected device IDs: blk=%d net=%d vsock=%d usb=%d", DevBlk, DevNet, DevVsock, DevUSB)
	}
	if OpBlockInfo != 1 || OpBlockReap != 3 || OpCameraStream != 2 || OpUSBReap != 7 {
		t.Fatalf("unexpected op IDs")
	}
}

func TestLoadLibrary(t *testing.T) {
	lib, err := Load("")
	if err != nil {
		t.Fatalf("Load default libunkernel.dll: %v", err)
	}
	if lib.Path() == "" {
		t.Fatal("empty resolved library path")
	}
	t.Logf("Loaded libunkernel: %s", lib.Path())
}
