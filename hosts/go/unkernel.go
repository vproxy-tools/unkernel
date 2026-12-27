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
	"sync"
	"time"

	"unkernel-host/internal/disk"
	"unkernel-host/internal/fs9p"
	"unkernel-host/internal/kwtty"
	"unkernel-host/internal/netdev"
	"unkernel-host/internal/netdev/nat"
	"unkernel-host/internal/netdev/webtransport"
	"unkernel-host/internal/runtime"
	"unkernel-host/internal/vsock"
)

// VM represents a running native unkernel virtual machine.
type VM struct {
	rt         *runtime.VM
	blk        *disk.Host
	vsock      *vsock.Host
	net        *netdev.Host
	natDev     *nat.Device
	nativeOnly bool
	stdioSrv   *nativeStdioServer

	mountMu  sync.Mutex
	p9Router *fs9p.ExportRouter
	mounts   map[string]*Mount
	direct   []MountConfig
}

// Mount represents an active host directory mounted inside the guest via 9P2000.L.
type Mount struct {
	vm         *VM
	exportName string
	guestPath  string
	hostPath   string
	readOnly   bool

	mu        sync.Mutex
	unmounted bool
}

// ExportName returns the 9P aname assigned to this mount.
func (m *Mount) ExportName() string { return m.exportName }

// GuestPath returns the normalized mount path inside the guest.
func (m *Mount) GuestPath() string { return m.guestPath }

// HostPath returns the sandboxed host directory path.
func (m *Mount) HostPath() string { return m.hostPath }

// ReadOnly reports whether the mount is read-only (:ro).
func (m *Mount) ReadOnly() bool { return m.readOnly }

// Unmount unmounts the directory inside the guest via `umount` and releases the
// 9P export and os.Root handle. Idempotent.
func (m *Mount) Unmount(ctx context.Context) error {
	m.mu.Lock()
	if m.unmounted {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	if !m.vm.rt.IsClosing() {
		cmd := "umount"
		args := []string{m.guestPath}
		if m.vm.nativeOnly {
			cmd = "/usr/bin/kwbox"
			args = []string{"umount", m.guestPath}
		}
		res, err := m.vm.Exec(ctx, cmd, args, ExecOptions{User: "root"})
		if err != nil {
			return fmt.Errorf("unkernel: umount %s: %w", m.guestPath, err)
		}
		if res.ExitCode != 0 {
			msg := strings.TrimSpace(string(res.Stderr) + string(res.Stdout))
			lower := strings.ToLower(msg)
			if !strings.Contains(lower, "not mounted") && !strings.Contains(lower, "invalid argument") && !strings.Contains(lower, "no such file") {
				return fmt.Errorf("unkernel: umount %s failed (exit=%d): %s", m.guestPath, res.ExitCode, msg)
			}
		}
	}

	m.mu.Lock()
	m.unmounted = true
	m.mu.Unlock()

	m.vm.mountMu.Lock()
	if m.vm.mounts[m.guestPath] == m {
		delete(m.vm.mounts, m.guestPath)
	}
	router := m.vm.p9Router
	m.vm.mountMu.Unlock()

	if router != nil {
		// Give guest v9fs a brief window to close the vsock session cleanly before force-closing.
		dl := time.Now().Add(500 * time.Millisecond)
		for router.IsAttached(m.exportName) && time.Now().Before(dl) {
			time.Sleep(10 * time.Millisecond)
		}
		return router.RemoveExport(m.exportName)
	}
	return nil
}

// Start boots a new native unkernel VM with configured disks and vsock transport.
func Start(ctx context.Context, cfg Config) (*VM, error) {
	var scratchTmpDir string
	cleanScratch := func() {
		if scratchTmpDir != "" {
			_ = os.RemoveAll(scratchTmpDir)
			scratchTmpDir = ""
		}
	}
	switch cfg.TmpfsExec {
	case "", "shmem":
	case "scratch":
		hasRoot := cfg.NativeOnly
		hasTmp := false
		for _, m := range cfg.SyscallMounts {
			if p, err := normalizeSyscallMountPath(m.GuestPath); err == nil {
				if p == "/" {
					hasRoot = true
				} else if p == "/tmp" {
					hasTmp = true
				}
			}
		}
		if hasRoot && !hasTmp {
			dir, err := os.MkdirTemp("", "unkernel-tmp-*")
			if err != nil {
				return nil, fmt.Errorf("unkernel: create scratch /tmp dir: %w", err)
			}
			// Keep the world-writable guest tmp below a private host directory.
			scratchTmpDir = dir
			dir = filepath.Join(dir, "tmp")
			if err = os.Mkdir(dir, 0700); err == nil {
				err = os.Chmod(dir, os.ModeSticky|0777)
			}
			if err != nil {
				cleanScratch()
				return nil, fmt.Errorf("unkernel: prepare scratch /tmp: %w", err)
			}
			mountsCopy := make([]MountConfig, len(cfg.SyscallMounts), len(cfg.SyscallMounts)+1)
			copy(mountsCopy, cfg.SyscallMounts)
			mountsCopy = append(mountsCopy, MountConfig{
				HostPath:   dir,
				GuestPath:  "/tmp",
				ReadOnly:   false,
				NativeExec: true,
			})
			cfg.SyscallMounts = mountsCopy
		}
	default:
		return nil, fmt.Errorf("unkernel: invalid TmpfsExec %q (expected shmem or scratch)", cfg.TmpfsExec)
	}

	calls, direct, hasRootFS, rootRO, err := prepareSyscalls(cfg)
	if err != nil {
		cleanScratch()
		return nil, err
	}
	nativeOnly := cfg.NativeOnly || hasRootFS
	if nativeOnly && !hasRootFS {
		cleanScratch()
		return nil, errors.New("unkernel: NativeOnly mode requires a rootfs --syscall-mount HOST_DIR:/[:rx|x]")
	}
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
		name := runtime.KernelName(int(cpus), nativeOnly)
		kernelPath, err = findArtifact(filepath.Join("native", "build", name))
		if err != nil {
			cleanScratch()
			return nil, fmt.Errorf("unkernel: locate %s: %w", name, err)
		}
	}
	initrdPath := cfg.InitrdPath
	initrdBytes := cfg.InitrdBytes
	if nativeOnly {
		initrdPath = ""
		initrdBytes = nil
	} else if initrdPath == "" && len(initrdBytes) == 0 {
		if found, err := findArtifact(filepath.Join("native", "build", "base.cpio")); err == nil {
			initrdPath = found
		}
	}
	cmdline := cfg.Cmdline
	if cmdline == "" {
		if nativeOnly {
			mode := "rw"
			if rootRO {
				mode = "ro"
			}
			cmdline = "console=hvc0 root=kwfile:1 rootfstype=kwfilefs " + mode + " bonding.max_bonds=0 ifb.numifbs=0 fb_tunnels=none"
		} else {
			cmdline = DefaultCmdline
		}
	}

	// Open configured block devices before starting CPU 0.
	var openedDisks []disk.BlockDevice
	closeOpened := func() {
		for _, d := range openedDisks {
			_ = d.Close()
		}
		cleanScratch()
	}

	if !nativeOnly && cfg.Distro != "" && cfg.Distro != "none" {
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

	dataDev := ""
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
		dataDev = fmt.Sprintf("/dev/wd%c", 'a'+len(openedDisks))
		openedDisks = append(openedDisks, d)
	}
	if len(openedDisks) > disk.MaxDevices {
		closeOpened()
		return nil, fmt.Errorf("unkernel: too many disks (%d > max %d)", len(openedDisks), disk.MaxDevices)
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

	// Pre-open 9P RootFS handles for NativeOnly boot_spec so kwinit mounts them directly.
	type preP9 struct {
		rfs       *fs9p.RootFS
		guestPath string
		hostPath  string
		readOnly  bool
		name      string
	}
	var preP9s []preP9
	closePreP9 := func() {
		for _, p := range preP9s {
			_ = p.rfs.Close()
		}
	}
	if nativeOnly && len(cfg.Mounts) > 0 {
		if cfg.DisableVsock {
			closeOpened()
			if netDevice != nil {
				_ = netDevice.Close()
			}
			return nil, errors.New("unkernel: 9P mounts require vsock (DisableVsock must be false)")
		}
		var bootP9 []nativeP9BootMount
		for i, mc := range cfg.Mounts {
			gp, err := normalizeGuestMountPath(mc.GuestPath)
			if err != nil {
				closePreP9()
				closeOpened()
				if netDevice != nil {
					_ = netDevice.Close()
				}
				return nil, err
			}
			rfs, err := fs9p.NewRootFS(mc.HostPath, mc.ReadOnly)
			if err != nil {
				closePreP9()
				closeOpened()
				if netDevice != nil {
					_ = netDevice.Close()
				}
				return nil, err
			}
			ename := fmt.Sprintf("m%d", i+1)
			preP9s = append(preP9s, preP9{
				rfs:       rfs,
				guestPath: gp,
				hostPath:  mc.HostPath,
				readOnly:  mc.ReadOnly,
				name:      ename,
			})
			bootP9 = append(bootP9, nativeP9BootMount{
				exportName: ename,
				guestPath:  gp,
				readOnly:   mc.ReadOnly,
			})
		}
		initrdBytes = buildNativeBootSpec(cfg, direct, bootP9, dataDev)
	} else if nativeOnly {
		initrdBytes = buildNativeBootSpec(cfg, direct, nil, dataDev)
	}

	v := &VM{
		direct:     direct,
		natDev:     natDev,
		nativeOnly: nativeOnly,
		mounts:     make(map[string]*Mount),
	}
	var bootErr error
	rt, err := runtime.Start(ctx, runtime.Options{
		Syscalls:             calls,
		DLLPath:              cfg.DLLPath,
		KernelPath:           kernelPath,
		InitrdPath:           initrdPath,
		InitrdBytes:          initrdBytes,
		Cmdline:              cmdline,
		MemoryBytes:          memMiB * 1024 * 1024,
		CPUs:                 cpus,
		ForceHighArena:       cfg.ForceHighArena,
		DisablePageReporting: cfg.DisablePageReporting,
		NativeOnly:           nativeOnly,
		ConsoleOut:           cfg.ConsoleOut,
		OnConsoleOutput:      cfg.OnConsoleOutput,
		OnPanicOutput:        cfg.OnPanicOutput,
		ConsoleRows:          cfg.ConsoleRows,
		ConsoleCols:          cfg.ConsoleCols,
		BeforeBoot: func(r *runtime.VM) {
			if scratchTmpDir != "" {
				dir := scratchTmpDir
				scratchTmpDir = ""
				r.RegisterStopHook(func() { _ = os.RemoveAll(dir) })
			}
			if len(openedDisks) > 0 {
				v.blk = disk.NewHost(r, openedDisks)
			}
			if netDevice != nil {
				v.net = netdev.NewHost(r, netDevice)
			}
			if !cfg.DisableVsock {
				v.vsock = vsock.NewHost(r)
				if nativeOnly && len(preP9s) > 0 {
					router, rerr := fs9p.NewExportRouter(v.vsock, fs9p.DefaultPort)
					if rerr != nil {
						bootErr = rerr
						return
					}
					v.p9Router = router
					r.RegisterStopHook(router.Close)
					for _, p := range preP9s {
						if _, rerr := router.AddExport(p.name, p.rfs); rerr != nil {
							bootErr = rerr
							return
						}
						v.mounts[p.guestPath] = &Mount{
							vm:         v,
							exportName: p.name,
							guestPath:  p.guestPath,
							hostPath:   p.hostPath,
							readOnly:   p.readOnly,
						}
					}
					preP9s = nil
				}
				if nativeOnly && cfg.Stdio == "pipes" {
					srv, serr := startNativeStdioServer(v.vsock, cfg.Stdin, cfg.Stdout, cfg.Stderr)
					if serr != nil {
						bootErr = serr
						return
					}
					v.stdioSrv = srv
					r.RegisterStopHook(srv.Close)
				}
			}
		},
	})
	if err != nil {
		closePreP9()
		closeOpened()
		if netDevice != nil {
			_ = netDevice.Close()
		}
		return nil, err
	}
	v.rt = rt
	if bootErr != nil {
		closePreP9()
		_ = v.Close()
		return nil, bootErr
	}

	// Mount any initial 9P host directories configured in Config.Mounts.
	if !nativeOnly && (len(cfg.Mounts) > 0 || calls.Enabled()) {
		mountCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			mountCtx, cancel = context.WithTimeout(ctx, 45*time.Second)
		}
		for _, mc := range cfg.Mounts {
			if _, err := v.Mount(mountCtx, mc); err != nil {
				if cancel != nil {
					cancel()
				}
				_ = v.Close()
				return nil, err
			}
		}
		err = v.setupSyscalls(mountCtx, cfg.SyscallNetNS)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			_ = v.Close()
			return nil, err
		}
	}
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

func normalizeGuestMountPath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00,") {
		return "", fmt.Errorf("unkernel: invalid guest mount path %q", p)
	}
	var parts []string
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("unkernel: guest mount path %q cannot contain '..'", p)
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "", errors.New("unkernel: guest mount path cannot be '/'")
	}
	return "/" + strings.Join(parts, "/"), nil
}

// Mount exposes a host directory inside the guest at cfg.GuestPath via 9P2000.L
// over kwvsock:564 using a Go 1.26 os.Root sandbox.
func (v *VM) Mount(ctx context.Context, cfg MountConfig) (*Mount, error) {
	if cfg.NativeExec {
		return nil, errors.New("unkernel: NativeExec requires SyscallMounts")
	}
	if v.rt.IsClosing() {
		return nil, ErrVMClosed
	}
	if v.vsock == nil {
		return nil, errors.New("unkernel: 9P mounts require vsock (DisableVsock must be false)")
	}
	guestPath, err := normalizeGuestMountPath(cfg.GuestPath)
	if err != nil {
		return nil, err
	}

	for _, m := range v.direct {
		if guestPath == m.GuestPath || strings.HasPrefix(guestPath, m.GuestPath+"/") {
			return nil, fmt.Errorf("unkernel: %s conflicts with kwfilefs mount %s", guestPath, m.GuestPath)
		}
	}
	rfs, err := fs9p.NewRootFS(cfg.HostPath, cfg.ReadOnly)
	if err != nil {
		return nil, err
	}

	v.mountMu.Lock()
	if _, exists := v.mounts[guestPath]; exists {
		v.mountMu.Unlock()
		_ = rfs.Close()
		return nil, fmt.Errorf("unkernel: %s is already mounted", guestPath)
	}
	if v.p9Router == nil {
		router, err := fs9p.NewExportRouter(v.vsock, fs9p.DefaultPort)
		if err != nil {
			v.mountMu.Unlock()
			_ = rfs.Close()
			return nil, err
		}
		v.p9Router = router
		v.rt.RegisterStopHook(router.Close)
	}
	expName, err := v.p9Router.AddExport("", rfs)
	if err != nil {
		v.mountMu.Unlock()
		_ = rfs.Close()
		return nil, err
	}
	m := &Mount{
		vm:         v,
		exportName: expName,
		guestPath:  guestPath,
		hostPath:   cfg.HostPath,
		readOnly:   cfg.ReadOnly,
	}
	v.mounts[guestPath] = m
	router := v.p9Router
	v.mountMu.Unlock()

	args := []string{"9p", expName, guestPath}
	if cfg.ReadOnly {
		args = append(args, "ro")
	}
	res, err := v.Exec(ctx, "/usr/bin/kwbox", args, ExecOptions{User: "root"})
	if err != nil || res.ExitCode != 0 {
		v.mountMu.Lock()
		delete(v.mounts, guestPath)
		v.mountMu.Unlock()
		_ = router.RemoveExport(expName)
		if err != nil {
			return nil, fmt.Errorf("unkernel: mount %s: %w", guestPath, err)
		}
		msg := strings.TrimSpace(string(res.Stderr) + string(res.Stdout))
		return nil, fmt.Errorf("unkernel: mount %s failed (exit=%d): %s", guestPath, res.ExitCode, msg)
	}
	return m, nil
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
			if v.nativeOnly {
				_, _ = kwtty.Exec(shutCtx, v.vsock, kwtty.ExecOptions{
					File: "/usr/bin/kwbox",
					Args: []string{"shutdown"},
					User: "root",
				})
				return
			}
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
	res, err := v.rt.Wait(ctx)
	if err == nil && v.stdioSrv != nil {
		// PID 1 halts the kernel before the normal socket close handshake.
		// Wake readers at EOF. Conn.Read drains buffered data before reporting
		// the closed connection, even for commands that fit in one packet.
		v.vsock.Close()
		v.stdioSrv.WaitDrain(2 * time.Second)
	}
	return res, err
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
