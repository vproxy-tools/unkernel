// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	unkernel "unkernel-host"
	"unkernel-host/internal/kwtty"
)

// Abstract sockets disappear with the owning run process, even on SIGKILL.
// Validate both peers before exchanging environment or command data.
func address(id string) *net.UnixAddr {
	return &net.UnixAddr{Net: "unix", Name: fmt.Sprintf("@unkernel.undocker.%d.%s", os.Geteuid(), id)}
}

func checkOwner(c *net.UnixConn, id string) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var peer *unix.Ucred
	var e error
	if err := raw.Control(func(fd uintptr) {
		peer, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if e != nil {
		return 0, e
	}
	if peer.Uid != uint32(os.Geteuid()) {
		return 0, os.ErrPermission
	}
	if pid, err := strconv.Atoi(id); err == nil && pid != int(peer.Pid) {
		return 0, errors.New("instance PID mismatch")
	}
	return int(peer.Pid), nil
}

type defaults struct {
	User, Workdir string
	Env           []string
}

type controlSockets []*net.UnixListener

func listenControl(name string) (controlSockets, error) {
	var listeners controlSockets
	for _, id := range []string{strconv.Itoa(os.Getpid()), name} {
		if id == "" {
			continue
		}
		l, err := net.ListenUnix("unix", address(id))
		if err != nil {
			listeners.Close()
			return nil, fmt.Errorf("instance %q: %w", id, err)
		}
		listeners = append(listeners, l)
	}
	return listeners, nil
}

func (s controlSockets) Close() {
	for _, l := range s {
		l.Close()
	}
}

func (s controlSockets) serve(ctx context.Context, vm *unkernel.VM, info instance, cfg defaults, cancelVM context.CancelCauseFunc) {
	for _, l := range s {
		go func() {
			for {
				c, err := l.AcceptUnix()
				if err != nil {
					return
				}
				go handleControl(ctx, c, vm, info, cfg, cancelVM)
			}
		}()
	}
}

// Exec switches to kwtty after its defaults header. Management requests never
// receive the guest environment or open a guest session just to inspect it.
func handleControl(ctx context.Context, c *net.UnixConn, vm *unkernel.VM, info instance, cfg defaults, cancelVM context.CancelCauseFunc) {
	defer c.Close()
	if _, err := checkOwner(c, ""); err != nil {
		return
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var req request
	if json.NewDecoder(io.LimitReader(c, 1024)).Decode(&req) != nil {
		return
	}
	if req.Op != "exec" {
		handleManagement(ctx, c, vm, info, req, cancelVM)
		return
	}
	c.SetDeadline(time.Time{})
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	guest, err := vm.DialTTY(ctx)
	if err != nil {
		return
	}
	defer guest.Close()
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if json.NewEncoder(c).Encode(cfg) != nil {
		return
	}
	c.SetWriteDeadline(time.Time{})
	go func() {
		io.Copy(guest, c)
		guest.Close()
	}()
	io.Copy(c, guest)
}

func execute(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("undocker exec [OPTIONS] PID|NAME COMMAND [ARG...]", flag.ContinueOnError)
	var overrides []string
	var user, cwd string
	var terminal terminalFlags
	commandFlags(fs, &overrides, &user, &cwd)
	terminal.register(fs, nil)
	if err := fs.Parse(args); err != nil {
		return 0, err
	}
	if fs.NArg() < 2 || !validName.MatchString(fs.Arg(0)) {
		return 0, errors.New(usage)
	}
	if cwd != "" && !filepath.IsAbs(cwd) {
		return 0, errors.New("working directory must be absolute")
	}
	id, file, argv := fs.Arg(0), fs.Arg(1), fs.Args()[2:]
	c, _, err := connect(ctx, id)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	if err = json.NewEncoder(c).Encode(request{Op: "exec"}); err != nil {
		return 0, err
	}
	c.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	var cfg defaults
	c.SetReadDeadline(time.Now().Add(35 * time.Second))
	if err := json.NewDecoder(io.LimitReader(c, 1<<20)).Decode(&cfg); err != nil {
		return 0, fmt.Errorf("instance %q unavailable: %w", id, err)
	}
	c.SetReadDeadline(time.Time{})
	if user == "" {
		user = cfg.User
		if user == "" {
			user = "0"
		}
	}
	if cwd == "" {
		cwd = cfg.Workdir
	}
	env := make(map[string]string)
	for _, v := range mergeEnv(cfg.Env, overrides) {
		k, value, _ := strings.Cut(v, "=")
		env[k] = value
	}

	var code, sig int
	if terminal.tty {
		rows, cols := kwtty.InitialTerminalSize(os.Stdout)
		session, err := kwtty.OpenPTYConn(ctx, c, kwtty.PTYOptions{
			File: file, Args: argv, User: user, Cwd: cwd, Env: env, Rows: rows, Cols: cols, Term: os.Getenv("TERM"),
		})
		if err != nil {
			return 0, err
		}
		defer session.Close()
		var result kwtty.ExitStatus
		if terminal.interactive {
			result, err = kwtty.AttachTerminal(ctx, session, os.Stdin, os.Stdout)
		} else {
			if _, err = io.Copy(os.Stdout, session); err == nil {
				result, err = session.Wait(ctx)
			}
		}
		if err != nil {
			return 0, err
		}
		code, sig = result.ExitCode, result.Signal
	} else {
		var in io.Reader
		if terminal.interactive {
			in = os.Stdin
		}
		result, err := kwtty.ExecConn(ctx, c, kwtty.ExecOptions{
			File: file, Args: argv, User: user, Cwd: cwd, Env: env,
		}, in, os.Stdout, os.Stderr)
		if err != nil {
			return 0, err
		}
		code, sig = result.ExitCode, result.Signal
	}
	if sig != 0 {
		return 128 + sig, nil
	}
	return code, nil
}
