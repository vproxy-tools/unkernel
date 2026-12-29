// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

// Command undocker pulls OCI images and starts a native-only unkernel VM.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	unkernel "unkernel-host"
	"unkernel-host/internal/kwtty"
	"unkernel-host/internal/oci"
)

const usage = `Usage: undocker pull [--plain-http] IMAGE
       undocker run [OPTIONS] IMAGE [COMMAND [ARG...]]
       undocker exec [OPTIONS] PID|NAME COMMAND [ARG...]
       undocker ps [-q]
       undocker stop [-s SIGNAL] [-t SECONDS] PID|NAME [...]
       undocker kill [-s SIGNAL] PID|NAME [...]
       undocker logs [-f] [--tail N] PID|NAME
Use "undocker run --help" for options.`

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "undocker:", err)
		var failure *unkernel.BootError
		if errors.As(err, &failure) {
			os.Exit(failure.Code)
		}
		os.Exit(125)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		fmt.Println(usage)
		return 0, nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	switch args[0] {
	case "pull":
		fs := flag.NewFlagSet("undocker pull", flag.ContinueOnError)
		plain := fs.Bool("plain-http", false, "use HTTP for a local registry")
		if err := fs.Parse(args[1:]); err != nil {
			return 0, err
		}
		if fs.NArg() != 1 {
			return 0, errors.New(usage)
		}
		img, err := oci.Load(ctx, fs.Arg(0), "always", *plain)
		if err != nil {
			return 0, err
		}
		fmt.Println(img.Digest)
		return 0, nil
	case "exec":
		return execute(ctx, args[1:])
	case "ps":
		return 0, listInstances(ctx, args[1:])
	case "stop", "kill":
		return 0, signalInstances(ctx, args[0], args[1:])
	case "logs":
		return 0, showLogs(ctx, args[1:])
	case "run", "_run":
		return launch(ctx, args[1:], args[0] == "_run")
	default:
		return 0, errors.New(usage)
	}
}

type options struct {
	terminalFlags
	cfg                                    unkernel.Config
	detach, plain, ro, entrySet            bool
	stdout, stderr, policy, network, entry string
	ports                                  []string
	name                                   string
	mounts                                 []mount
}

func (o *options) parse(args []string) ([]string, error) {
	fs := flag.NewFlagSet("undocker run [OPTIONS] IMAGE [COMMAND [ARG...]]", flag.ContinueOnError)
	cfg := &o.cfg
	fs.StringVar(&cfg.DLLPath, "dll", "", "path to libunkernel.so")
	fs.StringVar(&cfg.KernelPath, "kernel", "", "path to Native-Only vmlinux ELF")
	fs.Uint64Var(&cfg.MemoryMiB, "memory", 512, "guest RAM in MiB")
	fs.StringVar(&cfg.HugePages, "hugepages", "off", "Linux guest RAM backing: off, thp (hint), or required HugeTLB size 2M, 512M, 1G")
	fs.Func("cpus", "number of guest CPUs", func(v string) error {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("invalid CPU count %q", v)
		}
		cfg.CPUs = uint32(n)
		return nil
	})
	fs.BoolVar(&o.plain, "plain-http", false, "use HTTP for a local registry")
	fs.StringVar(&o.policy, "pull", "missing", "image pull policy (always, missing, never)")
	fs.BoolVar(&o.detach, "detach", false, "run in background and print the host PID")
	fs.BoolVar(&o.detach, "d", false, "alias for --detach")
	fs.StringVar(&o.stdout, "stdout", "", "append guest stdout to FILE (default when detached: instance stdout.log)")
	fs.StringVar(&o.stderr, "stderr", "", "append guest stderr to FILE (default when detached: instance stderr.log)")
	fs.StringVar(&o.network, "network", "nat", "network mode (nat, host, none)")
	fs.StringVar(&o.network, "net", "nat", "alias for --network")
	fs.StringVar(&cfg.TmpfsBackend, "tmpfs-backend", "", "temporary filesystem backing (auto, host or guest)")
	o.terminalFlags.register(fs, &o.detach)
	commandFlags(fs, &cfg.Env, &cfg.User, &cfg.Workdir)
	fs.StringVar(&o.name, "name", "", "instance name for exec, logs, stop and kill")
	fs.StringVar(&cfg.Hostname, "hostname", "", "guest hostname")
	fs.BoolVar(&o.ro, "read-only", false, "mount root filesystem read-only")
	fs.Func("entrypoint", "override image entrypoint", func(v string) error { o.entry = v; o.entrySet = true; return nil })
	publish := func(v string) error { o.ports = append(o.ports, v); return nil }
	fs.Func("publish", "forward host TCP [HOST:]PORT:GUESTPORT", publish)
	fs.Func("p", "alias for --publish", publish)
	fs.Func("mount", "mount type=bind|volume|tmpfs[,source=DIR|NAME],target=/path[,readonly][,backend=host|guest|auto][,exec=auto|native|noexec]", o.mount)
	fs.Func("volume", "mount HOST_DIR:/guest/path[:ro|rw] (repeatable)", o.volume)
	fs.Func("v", "alias for --volume", o.volume)
	fs.Func("tmpfs", "mount an empty tmpfs at /path", func(v string) error {
		return o.addMount(mount{Kind: "tmpfs", Target: v})
	})
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if o.name != "" && (!validName.MatchString(o.name) || strings.Trim(o.name, "0123456789") == "") {
		return nil, fmt.Errorf("invalid instance name %q", o.name)
	}
	if fs.NArg() == 0 {
		return nil, errors.New(usage)
	}
	if len(o.ports) > 0 && o.network != "nat" {
		return nil, errors.New("--publish requires --network nat")
	}
	switch o.network {
	case "none":
	case "host":
		cfg.HostNet = "init"
	case "nat":
		cfg.NAT = &unkernel.NATConfig{}
		for _, v := range o.ports {
			idx := strings.LastIndexByte(v, ':')
			if idx <= 0 {
				return nil, fmt.Errorf("invalid port mapping %q", v)
			}
			port, err := strconv.ParseUint(v[idx+1:], 10, 16)
			if err != nil || port == 0 {
				return nil, fmt.Errorf("invalid guest port in %q", v)
			}
			host := v[:idx]
			if !strings.Contains(host, ":") {
				host = "127.0.0.1:" + host
			}
			cfg.NAT.PortForwards = append(cfg.NAT.PortForwards, unkernel.PortForward{HostAddr: host, GuestPort: uint16(port)})
		}
	default:
		return nil, fmt.Errorf("unknown network mode %q", o.network)
	}
	return fs.Args(), nil
}

func (o *options) configure(image v1.ImageConfig, args []string) error {
	cfg := &o.cfg
	entry := image.Entrypoint
	if o.entrySet {
		entry = nil
		if o.entry != "" {
			entry = []string{o.entry}
		}
	} else if len(args) == 0 {
		args = image.Cmd
	}
	argv := append(entry, args...)
	if len(argv) == 0 || argv[0] == "" {
		return errors.New("no image command specified")
	}
	cfg.NativeOnly = true
	cfg.InitExit = "poweroff"
	cfg.PID1Mode = "direct"
	cfg.Init = argv[0]
	cfg.InitArgs = argv[1:]
	cfg.RootfsIDMap = "on"
	cfg.Stdio = "pipes"
	if o.tty {
		cfg.Stdio = "pty"
		cfg.ConsoleRows, cfg.ConsoleCols = kwtty.InitialTerminalSize(os.Stdout)
	}
	if cfg.Workdir == "" {
		cfg.Workdir = image.WorkingDir
	}
	if cfg.Workdir == "" {
		cfg.Workdir = "/"
	}
	if !filepath.IsAbs(cfg.Workdir) {
		return errors.New("working directory must be absolute")
	}
	if cfg.User == "" {
		cfg.User = image.User
	}
	cfg.Env = mergeEnv(image.Env, cfg.Env)
	if len(argv) > 256 || len(cfg.Env) > 256 || len(o.mounts) > 64 {
		return errors.New("too many native boot arguments, environment variables or mounts")
	}
	for _, group := range [][]string{argv, cfg.Env, {cfg.Workdir, cfg.User}} {
		for _, v := range group {
			if strings.ContainsRune(v, 0) {
				return errors.New("NUL byte in image configuration")
			}
		}
	}
	return nil
}

func launch(ctx context.Context, args []string, child bool) (code int, err error) {
	var ready *os.File
	if child {
		ready = os.NewFile(3, "startup")
		syscall.CloseOnExec(3)
		defer func() {
			if ready != nil {
				fmt.Fprint(ready, err)
				ready.Close()
			}
		}()
	}
	var o options
	cmd, err := o.parse(args)
	if err != nil {
		return 0, err
	}
	if o.detach && !child {
		return background(ctx, args)
	}
	img, err := oci.Load(ctx, cmd[0], o.policy, o.plain)
	if err != nil {
		return 0, err
	}
	if err = o.configure(img.Config, cmd[1:]); err != nil {
		return 0, err
	}
	cfg := &o.cfg
	root, cleanup, err := img.Root(ctx, cfg.Workdir, cfg.HostNet == "init")
	if err != nil {
		return 0, err
	}
	defer cleanup()
	if err = o.prepareMounts(root); err != nil {
		return 0, err
	}
	cfg.SyscallMounts = append(cfg.SyscallMounts, unkernel.MountConfig{HostPath: root, GuestPath: "/", ReadOnly: o.ro, NativeExec: true})
	control, err := listenControl(o.name)
	if err != nil {
		return 0, err
	}
	defer control.Close()
	// Foreground pipes historically forward stdin even without -i.
	if !child && (o.interactive || !o.tty) {
		cfg.Stdin = os.Stdin
	} else if child && o.interactive && !o.tty {
		// No attached reader yet. Keep the guest pipe open until VM exit.
		r, w, e := os.Pipe()
		if e != nil {
			return 0, e
		}
		defer r.Close()
		defer w.Close()
		cfg.Stdin = r
	}
	output, err := o.openOutput(child)
	if err != nil {
		return 0, err
	}
	defer output.close()
	ctx, cancelVM := context.WithCancelCause(ctx)
	defer cancelVM(nil)
	vm, err := unkernel.Start(ctx, *cfg)
	if err != nil {
		return 0, err
	}
	defer vm.Close()
	if err := output.publish(o.name); err != nil {
		return 0, err
	}
	inst := instance{PID: os.Getpid(), Name: o.name, Image: cmd[0], Network: o.network, Started: time.Now(), LogDir: output.dir}
	control.serve(ctx, vm, inst, defaults{User: cfg.User, Workdir: cfg.Workdir, Env: cfg.Env}, cancelVM)
	if ready != nil {
		fmt.Fprint(ready, "OK")
		ready.Close()
		ready = nil
	}
	// Canceling the startup context already requests VM termination. Wait
	// through shutdown so buffered output drains and the PTY restores the
	// caller's terminal before the process exits, including on SIGKILL.
	result, err := vm.Wait(context.WithoutCancel(ctx))
	if errors.Is(context.Cause(ctx), errKilled) {
		return 137, nil
	}
	if ctx.Err() != nil {
		return 130, nil
	}
	return int(result.Code), err
}
