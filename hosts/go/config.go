// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"io"

	"unkernel-host/internal/runtime"
)

// ExitReason classifies how a VM exited.
type ExitReason = runtime.ExitReason

const (
	ExitPoweroff = runtime.ExitPoweroff
	ExitHalt     = runtime.ExitHalt
	ExitReboot   = runtime.ExitReboot
	ExitPanic    = runtime.ExitPanic
	ExitStopped  = runtime.ExitStopped
	ExitError    = runtime.ExitError
)

// ExitResult describes the terminal state of a VM run.
type ExitResult = runtime.ExitResult

// ErrReentrantClose is returned when Close is invoked synchronously inside a VM callback.
var ErrReentrantClose = runtime.ErrReentrantClose

// ErrVMClosed is returned when operating on a closed VM.
var ErrVMClosed = runtime.ErrVMClosed

// Config configures a native unkernel VM instance.
type Config struct {
	// DLLPath optionally overrides the path to libunkernel.dll.
	DLLPath string
	// KernelPath is the path to external vmlinux.elf / vmlinux-smp.elf.
	// If empty, Start attempts to locate native/build/vmlinux[-smp].elf automatically.
	KernelPath string
	// InitrdPath is the path to base.cpio (mutually exclusive with InitrdBytes).
	InitrdPath string
	// InitrdBytes provides an in-memory initrd image.
	InitrdBytes []byte
	// Cmdline is the Linux kernel command line.
	Cmdline string
	// MemoryMiB sets guest RAM size in MiB (default 256, max 4096).
	MemoryMiB uint64
	// CPUs sets guest vCPU count (default 1; > 1 automatically selects vmlinux-smp.elf when KernelPath is empty).
	CPUs uint32
	// ForceHighArena requires the guest RAM arena to be mapped above 4 GiB.
	ForceHighArena bool
	// ConsoleOut receives guest hvc0 console output.
	ConsoleOut io.Writer
	// OnConsoleOutput is an optional callback for raw console chunks.
	OnConsoleOutput func([]byte)
	// OnPanicOutput is an optional callback for kernel panic log output.
	OnPanicOutput func([]byte)
	// ConsoleRows and ConsoleCols set initial hvc0 terminal dimensions (default 24x80).
	ConsoleRows uint16
	ConsoleCols uint16
}
