// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"unkernel-host/internal/runtime"
)

// VM represents a running native unkernel virtual machine.
type VM struct {
	rt *runtime.VM
}

// Start boots a new native unkernel VM.
func Start(ctx context.Context, cfg Config) (*VM, error) {
	cpus := cfg.CPUs
	if cpus == 0 {
		cpus = 1
	}
	memMiB := cfg.MemoryMiB
	if memMiB == 0 {
		memMiB = 256
	}
	kernelPath := cfg.KernelPath
	if kernelPath == "" {
		name := "vmlinux.elf"
		if cpus > 1 {
			name = "vmlinux-smp.elf"
		}
		found, err := findArtifact(filepath.Join("native", "build", name))
		if err != nil {
			return nil, fmt.Errorf("unkernel: locate %s: %w", name, err)
		}
		kernelPath = found
	}
	initrdPath := cfg.InitrdPath
	if initrdPath == "" && len(cfg.InitrdBytes) == 0 {
		if found, err := findArtifact(filepath.Join("native", "build", "base.cpio")); err == nil {
			initrdPath = found
		}
	}

	rt, err := runtime.Start(ctx, runtime.Options{
		DLLPath:         cfg.DLLPath,
		KernelPath:      kernelPath,
		InitrdPath:      initrdPath,
		InitrdBytes:     cfg.InitrdBytes,
		Cmdline:         cfg.Cmdline,
		MemoryBytes:     memMiB * 1024 * 1024,
		CPUs:            cpus,
		ForceHighArena:  cfg.ForceHighArena,
		ConsoleOut:      cfg.ConsoleOut,
		OnConsoleOutput: cfg.OnConsoleOutput,
		OnPanicOutput:   cfg.OnPanicOutput,
		ConsoleRows:     cfg.ConsoleRows,
		ConsoleCols:     cfg.ConsoleCols,
	})
	if err != nil {
		return nil, err
	}
	return &VM{rt: rt}, nil
}

// WriteConsole sends input bytes to the guest console (hvc0).
func (v *VM) WriteConsole(p []byte) error {
	return v.rt.WriteConsole(p)
}

// ResizeConsole notifies the guest console of a window resize.
func (v *VM) ResizeConsole(rows, cols uint16) {
	v.rt.ResizeConsole(rows, cols)
}

// LinuxBanner returns the Linux kernel version banner once booted.
func (v *VM) LinuxBanner() string {
	return v.rt.LinuxBanner()
}

// Wait blocks until the VM exits or ctx is cancelled.
func (v *VM) Wait(ctx context.Context) (ExitResult, error) {
	return v.rt.Wait(ctx)
}

// Close forcefully stops the VM (if still running) and releases all native resources.
// Strictly idempotent.
func (v *VM) Close() error {
	return v.rt.Close()
}

func findArtifact(rel string) (string, error) {
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for {
			cand := filepath.Join(dir, rel)
			if _, err := os.Stat(cand); err == nil {
				return cand, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), filepath.Base(rel))
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	return "", fmt.Errorf("%s not found in working tree", rel)
}
