// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	unkernel "unkernel-host"
	"unkernel-host/internal/kwtty"
	"unkernel-host/internal/mountspec"
)

// lineBufferedLogWriter forwards only complete newline-terminated lines from hvc0
// to dst, suppressing hvc0's unterminated login shell prompt (e.g. "~ ⇒ ") so it
// never duplicates the interactive kwtty PTY prompt.
type lineBufferedLogWriter struct {
	dst   io.Writer
	muted atomic.Bool
	mu    sync.Mutex
	buf   []byte
}

func (w *lineBufferedLogWriter) Write(p []byte) (int, error) {
	if w.muted.Load() || len(p) == 0 {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.muted.Load() {
		return len(p), nil
	}
	w.buf = append(w.buf, p...)
	for {
		idx := -1
		for i, b := range w.buf {
			if b == '\n' {
				idx = i
				break
			}
		}
		if idx < 0 {
			if len(w.buf) > 4096 {
				w.buf = w.buf[len(w.buf)-4096:]
			}
			break
		}
		line := w.buf[:idx+1]
		_, _ = w.dst.Write(line)
		w.buf = append(w.buf[:0], w.buf[idx+1:]...)
	}
	return len(p), nil
}

func (w *lineBufferedLogWriter) Mute() {
	w.muted.Store(true)
	w.mu.Lock()
	w.buf = nil
	w.mu.Unlock()
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func parseDiskSpec(spec string) unkernel.DiskConfig {
	if strings.HasSuffix(spec, ":ro") {
		return unkernel.DiskConfig{Path: strings.TrimSuffix(spec, ":ro"), ReadOnly: true}
	}
	return unkernel.DiskConfig{Path: spec}
}

func parsePortForwardSpec(spec string) (unkernel.PortForward, error) {
	idx := strings.LastIndex(spec, ":")
	if idx <= 0 || idx == len(spec)-1 {
		return unkernel.PortForward{}, fmt.Errorf("invalid --port %q (expected [HOST:]HOSTPORT:GUESTPORT)", spec)
	}
	gport, err := strconv.Atoi(spec[idx+1:])
	if err != nil || gport <= 0 || gport > 65535 {
		return unkernel.PortForward{}, fmt.Errorf("invalid guest port in %q", spec)
	}
	hostPart := spec[:idx]
	if !strings.Contains(hostPart, ":") {
		hostPart = "127.0.0.1:" + hostPart
	}
	return unkernel.PortForward{HostAddr: hostPart, GuestPort: uint16(gport)}, nil
}

const syscallMountSpec = "HOST_DIR:/guest/path[:rw|ro|r|rx|x|rwx]"

func parseMountSpec(option, spec string) (unkernel.MountConfig, error) {
	idx := strings.LastIndex(spec, ":/")
	if idx <= 0 {
		expected := "HOST_DIR:/guest/path[:ro]"
		if option == "syscall-mount" {
			expected = syscallMountSpec
		}
		return unkernel.MountConfig{}, fmt.Errorf("invalid --%s %q (expected %s)", option, spec, expected)
	}
	m := unkernel.MountConfig{HostPath: spec[:idx], GuestPath: spec[idx+1:]}
	if option == "mount" {
		m.GuestPath, m.ReadOnly = strings.CutSuffix(m.GuestPath, ":ro")
	} else if path, mode, ok := strings.Cut(m.GuestPath, ":"); ok {
		m.GuestPath = path
		switch mode {
		case "rw":
		case "ro", "r":
			m.ReadOnly = true
		case "rx":
			m.ReadOnly, m.NativeExec = true, true
		case "x", "rwx":
			m.NativeExec = true
		default:
			return unkernel.MountConfig{}, fmt.Errorf("invalid --%s %q (expected %s)", option, spec, syscallMountSpec)
		}
	}
	return m, nil
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("unkernel", flag.ContinueOnError)
	var (
		dllPath               = fs.String("dll", "", "path to libunkernel.dll / libunkernel.so / libunkernel.dylib")
		kernelPath            = fs.String("kernel", "", "kernel image path (default selected by execution mode and CPUs)")
		initrdPath            = fs.String("initrd", "", "path to base.cpio")
		distro                = fs.String("distro", "alpine", "distro root image: alpine, debian, none, or FILE")
		dataDisk              = fs.String("data", "", "persistent ext4 data disk image path")
		dataTemplate          = fs.String("data-template", "", "optional kwsparse.gz template for new data disk")
		cpus                  = fs.Uint("cpus", 1, "number of guest vCPUs")
		dpdkWorkers           = fs.String("dpdk-workers", "", "default guest vCPUs for DPDK ports, must match their union")
		dpdkCPUMap            = fs.String("dpdk-cpu-map", "", "host CPU list in vCPU order")
		goCPUs                = fs.String("go-cpus", "", "host CPUs for Go (default all management CPUs)")
		dpdkDMA               = fs.String("dpdk-dma", "", "DPDK DMA policy: auto, pool or full")
		dpdkPorts             multiFlag
		memoryMiB             = fs.Uint64("memory", 512, "guest RAM in MiB (max 65536)")
		hugePages             = fs.String("hugepages", "off", "Linux guest RAM backing: off, thp (hint), or required HugeTLB size 2M, 512M, 1G")
		cmdline               = fs.String("cmdline", "", "override kernel command line")
		nativeOnly            = fs.Bool("native-only", false, "run all userspace natively without kwemu or base.cpio")
		allowBPFJIT           = fs.Bool("allow-bpf-jit", false, "permit the guest to enable the BPF JIT via net.core.bpf_jit_enable")
		initProg              = fs.String("init", "", "direct PID 1 executable path")
		pid1Mode              = fs.String("pid1-mode", "", "PID 1 mode: direct, idle or system")
		workdir               = fs.String("workdir", "", "direct PID 1 working directory")
		hostname              = fs.String("hostname", "", "guest hostname")
		stdioMode             = fs.String("stdio", "", "PID 1 stdio: console (default), pipes or pty")
		hostNet               = fs.String("host-net", "", "host networking: init or netns:NAME")
		initExit              = fs.String("init-exit", "", "on PID 1 exit: panic (initramfs system default) or poweroff")
		noTTYDaemon           = fs.Bool("no-tty-daemon", false, "disable background kwbox tty serve in direct or idle mode")
		rootfsIDMap           = fs.String("rootfs-idmap", "auto", "map credentials on the exported root (auto, on or off)")
		tmpfsBackend          = fs.String("tmpfs-backend", "", "temporary filesystem backing: auto, host or guest")
		tmpfsExec             = fs.String("tmpfs-exec", "", "tmpfs execution policy (auto, native, emu or noexec)")
		user                  = fs.String("user", "", "guest user for PTY / exec / direct PID 1")
		execCmd               = fs.String("exec", "", "run a command via kwtty sh -c and exit")
		consoleMode           = fs.Bool("console", false, "attach directly to hvc0 console instead of kwtty PTY")
		showBootLog           = fs.Bool("boot-log", false, "print kernel hvc0 console output to stderr")
		timeout               = fs.Duration("timeout", 0, "optional overall timeout (e.g. 60s)")
		wtURL                 = fs.String("wt", "", "WebTransport L2 bridge URL (e.g. https://172.x.x.x:4433/net)")
		wtHash                = fs.String("wt-hash", "", "SHA-256 cert hash for self-signed WebTransport server (base64 or hex)")
		wtInsecure            = fs.Bool("wt-insecure", false, "skip TLS verification for WebTransport server (dev only)")
		noNet                 = fs.Bool("no-net", false, "disable networking (otherwise defaults to pure-Go NAT unless --wt is set)")
		ipv6                  = fs.Bool("ipv6", false, "enable IPv6 SLAAC + NAT66 + AAAA DNS (default false)")
		allowLoop             = fs.Bool("allow-host-loopback", false, "allow guest NAT traffic to host loopback (default false)")
		disks                 multiFlag
		ports                 multiFlag
		envs                  multiFlag
		mounts, syscallMounts multiFlag
		nativeLibs            multiFlag
		syscallNetNS          string
	)
	fs.StringVar(workdir, "w", "", "shorthand for --workdir")
	fs.StringVar(user, "u", "", "shorthand for --user")
	fs.Var(&envs, "env", "program environment variable KEY=VALUE (repeatable)")
	fs.Var(&envs, "e", "shorthand for --env")
	fs.Var(&disks, "disk", "attach disk image FILE or FILE:ro (repeatable)")
	fs.Var(&dpdkPorts, "dpdk-port", "DPDK ring:pair0 then optionally ring:pair1, optionally append ,workers=2,4-5 or ,rx-workers=2-3,tx-workers=4-5")
	fs.Var(&ports, "port", "forward host TCP port to guest: [HOST:]HOSTPORT:GUESTPORT (repeatable)")
	fs.Func("syscall-netns", "publish host TCP/UDP as /run/netns/NAME", func(name string) error {
		if name == "" || name == "." || name == ".." || len(name) > 255 || strings.ContainsAny(name, "/\x00") {
			return fmt.Errorf("invalid network namespace name %q", name)
		}
		syscallNetNS = name
		return nil
	})
	fs.Var(&nativeLibs, "native-lib", "Hybrid native libraries: add HOST_DIR[:GUEST_DIR], remove -DIR or reset with - (repeatable)")
	fs.Var(&syscallMounts, "syscall-mount", "mount host directory via kwfilefs: "+syscallMountSpec+" (x enables native execution, / selects an exported root, repeatable)")
	fs.Var(&mounts, "mount", "9P HOST_DIR:/guest/path[:ro] or type=tmpfs,target=/path[,backend=host|guest|auto][,exec=auto|native|emu|noexec][,ro] (repeatable)")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	var dpdk *unkernel.DPDKConfig
	if *dpdkWorkers != "" || *goCPUs != "" || *dpdkCPUMap != "" || *dpdkDMA != "" || len(dpdkPorts) > 0 {
		dpdk = &unkernel.DPDKConfig{Workers: *dpdkWorkers, CPUMap: *dpdkCPUMap, DMA: *dpdkDMA, Ports: dpdkPorts}
		if *cpus > 16 {
			fmt.Fprintln(os.Stderr, "DPDK supports at most 16 vCPUs")
			return 2
		}
		if err := dpdk.LaunchDPDK(uint32(*cpus), *goCPUs); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	var diskCfgs []unkernel.DiskConfig
	for _, spec := range disks {
		diskCfgs = append(diskCfgs, parseDiskSpec(spec))
	}

	var conOut io.Writer
	var bootLog *lineBufferedLogWriter
	if *consoleMode {
		conOut = os.Stdout
	} else if *showBootLog {
		bootLog = &lineBufferedLogWriter{dst: os.Stderr}
		conOut = bootLog
	}

	var wtCfg *unkernel.WebTransportConfig
	var natCfg *unkernel.NATConfig
	if *wtURL != "" {
		wtCfg = &unkernel.WebTransportConfig{
			URL:      *wtURL,
			CertHash: *wtHash,
			Insecure: *wtInsecure,
		}
	} else if !*noNet && *hostNet != "init" {
		var pfs []unkernel.PortForward
		for _, spec := range ports {
			pf, err := parsePortForwardSpec(spec)
			if err != nil {
				fmt.Fprintf(os.Stderr, "unkernel: %v\n", err)
				return 2
			}
			pfs = append(pfs, pf)
		}
		natCfg = &unkernel.NATConfig{
			AllowHostLoopback: *allowLoop,
			IPv6:              *ipv6,
			PortForwards:      pfs,
		}
	}

	var mountCfgs, direct []unkernel.MountConfig
	for _, spec := range mounts {
		if strings.HasPrefix(spec, "type=") || strings.Contains(spec, ",type=") {
			m, err := mountspec.Parse(spec)
			if err == nil && m.Kind != "tmpfs" {
				err = errors.New("expected type=tmpfs or HOST_DIR:/guest/path[:ro]")
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "unkernel: %v\n", err)
				return 2
			}
			direct = append(direct, unkernel.MountConfig{Tmpfs: true, GuestPath: m.Target, ReadOnly: m.ReadOnly, TmpfsBackend: m.Backend, TmpfsExec: m.Exec})
			continue
		}
		mc, err := parseMountSpec("mount", spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "unkernel: %v\n", err)
			return 2
		}
		mountCfgs = append(mountCfgs, mc)
	}

	hasRootFS := false
	for _, spec := range syscallMounts {
		mc, err := parseMountSpec("syscall-mount", spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "unkernel: %v\n", err)
			return 2
		}
		if mc.IsRoot() {
			hasRootFS = true
		}
		direct = append(direct, mc)
	}
	// Interactive invocations request a shell. An --exec client leaves
	// PID 1 idle by default, just like a headless SDK caller.
	// Preserve a bare initramfs program as a one-shot PTY session. The
	// explicit "-- program" form selects direct launch on either root.
	program := fs.Args()
	split := len(args) - len(program)
	initial := *initProg != "" || *pid1Mode == "direct" || (*pid1Mode == "" &&
		(hasRootFS || *stdioMode != "" || (split > 0 && args[split-1] == "--")))
	init := *initProg
	var initArgs []string
	if initial {
		initArgs, program = program, nil
	}
	if hasRootFS && init == "" && len(initArgs) == 0 && *pid1Mode == "" && *execCmd == "" {
		init = "/bin/sh"
	}
	streamMode := (*stdioMode == "pipes" || *stdioMode == "pty") && *execCmd == ""
	if (init != "" || len(initArgs) != 0 || (hasRootFS && *pid1Mode == "system" && len(program) == 0)) && *execCmd == "" && !streamMode && !*consoleMode {
		*consoleMode = true
		conOut = os.Stdout
	}
	if streamMode && *showBootLog && conOut == nil {
		conOut = os.Stderr
	}
	var pipeIn io.Reader
	var pipeOut, pipeErr io.Writer
	if streamMode {
		pipeIn = os.Stdin
		pipeOut = os.Stdout
		pipeErr = os.Stderr
	}
	rows, cols := kwtty.InitialTerminalSize(os.Stdout)
	vm, err := unkernel.Start(ctx, unkernel.Config{
		SyscallMounts: direct,
		NativeLibs:    nativeLibs,
		SyscallNetNS:  syscallNetNS,
		NativeOnly:    *nativeOnly,
		AllowBPFJIT:   *allowBPFJIT,
		Init:          init,
		InitArgs:      initArgs,
		PID1Mode:      *pid1Mode,
		Workdir:       *workdir,
		Env:           envs,
		User:          *user,
		Hostname:      *hostname,
		Stdio:         *stdioMode,
		HostNet:       *hostNet,
		InitExit:      *initExit,
		NoTTYDaemon:   *noTTYDaemon,
		RootfsIDMap:   *rootfsIDMap,
		TmpfsBackend:  *tmpfsBackend,
		TmpfsExec:     *tmpfsExec,
		Stdin:         pipeIn,
		Stdout:        pipeOut,
		Stderr:        pipeErr,
		DLLPath:       *dllPath,
		KernelPath:    *kernelPath,
		InitrdPath:    *initrdPath,
		Distro:        *distro,
		DataDisk:      *dataDisk,
		DataTemplate:  *dataTemplate,
		Disks:         diskCfgs,
		Mounts:        mountCfgs,
		WebTransport:  wtCfg,
		NAT:           natCfg,
		Cmdline:       *cmdline,
		MemoryMiB:     *memoryMiB,
		HugePages:     *hugePages,
		CPUs:          uint32(*cpus),
		DPDK:          dpdk,
		ConsoleOut:    conOut,
		ConsoleRows:   rows,
		ConsoleCols:   cols,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "unkernel: start failed: %v\n", err)
		var failure *unkernel.BootError
		if errors.As(err, &failure) {
			return failure.Code
		}
		return 1
	}
	defer vm.Close()

	if streamMode {
		res, err := vm.Wait(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return 130
			}
			fmt.Fprintf(os.Stderr, "unkernel: wait failed: %v\n", err)
			return 1
		}
		return int(res.Code)
	}

	// Non-interactive single command execution via kwtty.
	if *execCmd != "" {
		res, err := vm.Exec(ctx, "sh", []string{"-c", *execCmd}, unkernel.ExecOptions{
			User: *user,
		})
		if bootLog != nil {
			bootLog.Mute()
		}
		if len(res.Stdout) > 0 {
			_, _ = os.Stdout.Write(res.Stdout)
		}
		if len(res.Stderr) > 0 {
			_, _ = os.Stderr.Write(res.Stderr)
		}
		shutCtx, cancelShut := context.WithTimeout(context.Background(), 15*time.Second)
		_, _ = vm.Shutdown(shutCtx)
		cancelShut()
		if err != nil {
			fmt.Fprintf(os.Stderr, "unkernel: exec failed: %v\n", err)
			return 1
		}
		if res.Signal != 0 {
			return 128 + res.Signal
		}
		return res.ExitCode
	}

	// A guest poweroff or reboot can stop CPU 0 while a PTY is still
	// waiting for data, or while a replacement shell is opening.
	termCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	quit := errors.New("local terminal escape")
	escape := func() { cancel(quit) }
	if *consoleMode {
		var res unkernel.ExitResult
		console := kwtty.Terminal{
			Write: vm.WriteConsole, Resize: vm.ResizeConsole, Quit: escape,
			Wait: func(ctx context.Context) error {
				var err error
				res, err = vm.Wait(ctx)
				return err
			},
		}
		err := console.Attach(termCtx, os.Stdin, os.Stdout)
		if context.Cause(termCtx) == quit {
			return 0
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "unkernel: console failed: %v\n", err)
			return 1
		}
		return int(res.Code)
	}

	exited := errors.New("VM exited")
	go func() {
		if _, err := vm.Wait(termCtx); err == nil {
			cancel(exited)
		}
	}()
	opts := unkernel.PTYOptions{User: *user}
	if len(program) > 0 {
		opts.File, opts.Args = program[0], program[1:]
	}

	open := func(ctx context.Context) (*unkernel.PTYSession, error) {
		opts.Rows, opts.Cols = kwtty.InitialTerminalSize(os.Stdout)
		return vm.OpenPTY(ctx, opts)
	}
	var st unkernel.PTYExitStatus
	sess, err := open(termCtx)
	if err == nil {
		if bootLog != nil {
			bootLog.Mute()
		}
		if opts.File != "" {
			open = nil
		}
		terminal := kwtty.PTYTerminal(sess, os.Stdout, &st, open)
		if opts.File == "" {
			terminal.Quit = escape
		}
		err = terminal.Attach(termCtx, os.Stdin, os.Stdout)
		_ = sess.Close()
	}

	if context.Cause(termCtx) == quit {
		return 0
	}
	if ctx.Err() != nil {
		return 130
	}
	if context.Cause(termCtx) == exited {
		res, _ := vm.Wait(ctx)
		return int(res.Code)
	}
	shutCtx, cancelShut := context.WithTimeout(context.Background(), 15*time.Second)
	res, shutErr := vm.Shutdown(shutCtx)
	cancelShut()
	if err == nil {
		err = st.Err
	}
	if err != nil {
		if opts.File == "" && shutErr == nil && st.Err != nil {
			// The guest may close kwtty before completing its shutdown.
			return int(res.Code)
		}
		fmt.Fprintf(os.Stderr, "unkernel: interactive session failed: %v\n", err)
		return 1
	}
	if st.Signal != 0 {
		return 128 + st.Signal
	}
	return st.ExitCode
}
