// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"unkernel-host/internal/disk"
	"unkernel-host/internal/kwtty"
	"unkernel-host/internal/netdev"
	"unkernel-host/internal/netdev/nat"
	"unkernel-host/internal/netdev/webtransport"
	"unkernel-host/internal/runtime"
	"unkernel-host/internal/vsock"
)

// VM represents a running native unkernel virtual machine.
type VM struct {
	rt     *runtime.VM
	blk    *disk.Host
	vsock  *vsock.Host
	net    *netdev.Host
	natDev *nat.Device
}

// Start boots a new native unkernel VM with configured disks and vsock transport.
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
	cmdline := cfg.Cmdline
	if cmdline == "" {
		cmdline = "console=hvc0 rdinit=/init"
	}

	// Open configured block devices before starting CPU 0.
	var openedDisks []disk.BlockDevice
	closeOpened := func() {
		for _, d := range openedDisks {
			_ = d.Close()
		}
	}

	if cfg.Distro != "" && cfg.Distro != "none" {
		distroPath, err := resolveDistroPath(cfg.Distro)
		if err != nil {
			return nil, err
		}
		d, err := disk.OpenFileDisk(distroPath, true)
		if err != nil {
			return nil, err
		}
		openedDisks = append(openedDisks, d)
	}

	for _, dc := range cfg.Disks {
		d, err := disk.OpenFileDisk(dc.Path, dc.ReadOnly)
		if err != nil {
			closeOpened()
			return nil, err
		}
		openedDisks = append(openedDisks, d)
	}

	if cfg.DataDisk != "" {
		tmpl := cfg.DataTemplate
		if tmpl == "" {
			tmpl, _ = findArtifact(filepath.Join("vendor", "build", "disk", "kwdata.kwsparse.gz"))
		}
		if err := disk.EnsureDataDisk(cfg.DataDisk, tmpl); err != nil {
			closeOpened()
			return nil, fmt.Errorf("unkernel: prepare data disk: %w", err)
		}
		d, err := disk.OpenFileDisk(cfg.DataDisk, false)
		if err != nil {
			closeOpened()
			return nil, err
		}
		openedDisks = append(openedDisks, d)
	}

	netDevice := cfg.NetDevice
	var natDev *nat.Device
	if netDevice == nil && cfg.WebTransport != nil {
		wtDev, err := webtransport.New(*cfg.WebTransport)
		if err != nil {
			closeOpened()
			return nil, fmt.Errorf("unkernel: configure webtransport: %w", err)
		}
		netDevice = wtDev
	} else if netDevice == nil && cfg.NAT != nil {
		nd, err := nat.New(*cfg.NAT)
		if err != nil {
			closeOpened()
			return nil, fmt.Errorf("unkernel: configure nat: %w", err)
		}
		natDev = nd
		netDevice = nd
	}

	v := &VM{natDev: natDev}
	rt, err := runtime.Start(ctx, runtime.Options{
		DLLPath:         cfg.DLLPath,
		KernelPath:      kernelPath,
		InitrdPath:      initrdPath,
		InitrdBytes:     cfg.InitrdBytes,
		Cmdline:         cmdline,
		MemoryBytes:     memMiB * 1024 * 1024,
		CPUs:            cpus,
		ForceHighArena:  cfg.ForceHighArena,
		ConsoleOut:      cfg.ConsoleOut,
		OnConsoleOutput: cfg.OnConsoleOutput,
		OnPanicOutput:   cfg.OnPanicOutput,
		ConsoleRows:     cfg.ConsoleRows,
		ConsoleCols:     cfg.ConsoleCols,
		BeforeBoot: func(r *runtime.VM) {
			if len(openedDisks) > 0 {
				v.blk = disk.NewHost(r, openedDisks)
			}
			if netDevice != nil {
				v.net = netdev.NewHost(r, netDevice)
			}
			if !cfg.DisableVsock {
				v.vsock = vsock.NewHost(r)
			}
		},
	})
	if err != nil {
		closeOpened()
		if netDevice != nil {
			_ = netDevice.Close()
		}
		return nil, err
	}
	v.rt = rt
	return v, nil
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

// BlockStats returns block I/O counters (zero value if no disks are attached).
func (v *VM) BlockStats() BlockStats {
	if v.blk == nil {
		return BlockStats{}
	}
	return v.blk.Stats()
}

// NetStats returns kwnet frame counters (zero value if networking is disabled).
func (v *VM) NetStats() NetStats {
	if v.net == nil {
		return NetStats{}
	}
	return v.net.Stats()
}

// ForwardedAddrs returns the bound host addresses for NAT PortForwards (empty if NAT is not used).
func (v *VM) ForwardedAddrs() []string {
	if v.natDev == nil {
		return nil
	}
	return v.natDev.ForwardedAddrs()
}

// Exec runs a program in the guest over kwtty PIPES mode and returns its output and exit code.
func (v *VM) Exec(ctx context.Context, file string, args []string, opts ...ExecOptions) (ExecResult, error) {
	if v.rt.IsClosing() {
		return ExecResult{ExitCode: -1}, ErrVMClosed
	}
	if v.vsock == nil {
		return ExecResult{ExitCode: -1}, errors.New("unkernel: vsock is disabled")
	}
	var o ExecOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	return kwtty.Exec(ctx, v.vsock, kwtty.ExecOptions{
		File:      file,
		Args:      args,
		Cwd:       o.Cwd,
		User:      o.User,
		Env:       o.Env,
		Stdin:     o.Stdin,
		MaxBuffer: o.MaxBuffer,
	})
}

// OpenPTY opens an interactive PTY session over kwtty.
func (v *VM) OpenPTY(ctx context.Context, opts PTYOptions) (*PTYSession, error) {
	if v.rt.IsClosing() {
		return nil, ErrVMClosed
	}
	if v.vsock == nil {
		return nil, errors.New("unkernel: vsock is disabled")
	}
	return kwtty.OpenPTY(ctx, v.vsock, opts)
}

// Interactive opens a PTY session and attaches it to stdin/stdout with raw mode,
// resize polling, and guaranteed terminal restoration.
func (v *VM) Interactive(ctx context.Context, opts PTYOptions, stdin, stdout *os.File) (PTYExitStatus, error) {
	if opts.Rows == 0 || opts.Cols == 0 {
		r, c := kwtty.InitialTerminalSize(stdout)
		if opts.Rows == 0 {
			opts.Rows = r
		}
		if opts.Cols == 0 {
			opts.Cols = c
		}
	}
	sess, err := v.OpenPTY(ctx, opts)
	if err != nil {
		return PTYExitStatus{ExitCode: -1}, err
	}
	defer sess.Close()
	return kwtty.AttachTerminal(ctx, sess, stdin, stdout)
}

// ConnectGuest opens a raw TCP stream to 127.0.0.1:tcpPort inside the guest via kwtty CONNECT.
func (v *VM) ConnectGuest(ctx context.Context, tcpPort uint16) (net.Conn, error) {
	if v.rt.IsClosing() {
		return nil, ErrVMClosed
	}
	if v.vsock == nil {
		return nil, errors.New("unkernel: vsock is disabled")
	}
	return kwtty.ConnectGuest(ctx, v.vsock, tcpPort)
}

// Shutdown gracefully powers off the guest (invoking /usr/lib/kw/shutdown to stop
// processes, clean up /data via data-stop, and sync disks) and waits for VM exit.
// Expected kwtty disconnections mid-shutdown are ignored; the VM's exit result is authoritative.
func (v *VM) Shutdown(ctx context.Context) (ExitResult, error) {
	if v.rt.IsClosing() {
		return v.Wait(ctx)
	}
	shutCtx, cancelShut := context.WithCancel(ctx)
	defer cancelShut()

	triggerDone := make(chan struct{})
	go func() {
		defer close(triggerDone)
		if v.vsock != nil {
			_, _ = kwtty.Exec(shutCtx, v.vsock, kwtty.ExecOptions{
				File: "sh",
				Args: []string{"-c", "if [ -x /usr/local/sbin/poweroff ]; then exec /usr/local/sbin/poweroff; else exec poweroff; fi"},
				User: "root",
			})
			return
		}
		_ = v.rt.WriteConsole([]byte("poweroff\n"))
	}()

	res, err := v.Wait(ctx)
	cancelShut()
	<-triggerDone
	return res, err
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

func resolveDistroPath(spec string) (string, error) {
	if !strings.ContainsAny(spec, `/\`) && !strings.HasSuffix(spec, ".erofs") && !strings.HasSuffix(spec, ".ext4") {
		if p, err := findArtifact(filepath.Join("vendor", "build", "distro", spec+".erofs")); err == nil {
			return p, nil
		}
		if p, err := findArtifact(filepath.Join("vendor", "build", "distro", spec+".ext4")); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("unkernel: distro %q not found in vendor/build/distro", spec)
	}
	if _, err := os.Stat(spec); err != nil {
		return "", fmt.Errorf("unkernel: distro image %s: %w", spec, err)
	}
	return spec, nil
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
