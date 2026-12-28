// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"
	unkernel "unkernel-host"
)

type instance struct {
	PID                          int
	Name, Image, Network, LogDir string
	Started                      time.Time
}

type request struct {
	Op      string
	Signal  int
	Timeout int
}

type reply struct {
	Instance instance
	Error    string
}

var errKilled = errors.New("forced instance shutdown")

func connect(ctx context.Context, id string) (*net.UnixConn, int, error) {
	if !validName.MatchString(id) {
		return nil, 0, fmt.Errorf("invalid instance %q", id)
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	raw, err := d.DialContext(ctx, "unix", address(id).Name)
	if err != nil {
		return nil, 0, fmt.Errorf("no running instance %q: %w", id, err)
	}
	c := raw.(*net.UnixConn)
	pid, err := checkOwner(c, id)
	if err != nil {
		c.Close()
		return nil, 0, err
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c, pid, nil
}

func inspect(ctx context.Context, id string) (instance, error) {
	c, pid, err := connect(ctx, id)
	if err != nil {
		return instance{}, err
	}
	defer c.Close()
	if err = json.NewEncoder(c).Encode(request{Op: "info"}); err != nil {
		return instance{}, err
	}
	var r reply
	if err = json.NewDecoder(io.LimitReader(c, 65536)).Decode(&r); err != nil {
		return instance{}, err
	}
	if r.Instance.PID != pid {
		return instance{}, errors.New("instance PID mismatch")
	}
	return r.Instance, nil
}

// Only live abstract listening sockets are listed. The PID socket is unique
// even when a second listener is registered under a human-readable name.
func listInstances(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("undocker ps", flag.ContinueOnError)
	quiet := fs.Bool("q", false, "print only host PIDs")
	fs.BoolVar(quiet, "quiet", false, "alias for -q")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(usage)
	}
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return err
	}
	defer f.Close()
	var pids []int
	prefix := address("").Name
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) != 8 || fields[3] != "00010000" || !strings.HasPrefix(fields[7], prefix) {
			continue
		}
		if pid, err := strconv.Atoi(strings.TrimPrefix(fields[7], prefix)); err == nil {
			pids = append(pids, pid)
		}
	}
	if err := lines.Err(); err != nil {
		return err
	}
	slices.Sort(pids)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if !*quiet {
		fmt.Fprintln(w, "PID\tNAME\tIMAGE\tSTATUS\tNETWORK")
	}
	for _, pid := range slices.Compact(pids) {
		info, err := inspect(ctx, strconv.Itoa(pid))
		if err != nil {
			// An instance can exit between enumeration and connect.
			continue
		}
		if *quiet {
			fmt.Fprintln(w, pid)
			continue
		}
		fmt.Fprintf(w, "%d\t%s\t%s\tUp %s\t%s\n", pid, info.Name, info.Image, time.Since(info.Started).Truncate(time.Second), info.Network)
	}
	return w.Flush()
}

func parseSignal(s string) (int, error) {
	if sig, err := strconv.Atoi(s); err == nil && sig > 0 && sig <= 64 {
		return sig, nil
	}
	name := strings.TrimPrefix(strings.ToUpper(s), "SIG")
	if sig := unix.SignalNum("SIG" + name); sig != 0 {
		return int(sig), nil
	}
	return 0, fmt.Errorf("invalid signal %q", s)
}

func signalInstances(ctx context.Context, op string, args []string) error {
	fs := flag.NewFlagSet("undocker "+op, flag.ContinueOnError)
	def := "KILL"
	req := request{Op: op}
	if op == "stop" {
		def = "TERM"
		fs.IntVar(&req.Timeout, "timeout", 10, "seconds before forced shutdown")
		fs.IntVar(&req.Timeout, "t", 10, "alias for --timeout")
	}
	sig := fs.String("signal", def, "signal name or number")
	fs.StringVar(sig, "s", def, "alias for --signal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New(usage)
	}
	if req.Timeout < 0 || int64(req.Timeout) > maxTimeout {
		return errors.New("invalid stop timeout")
	}
	var err error
	req.Signal, err = parseSignal(*sig)
	if err != nil {
		return err
	}
	var failures []error
	for _, id := range fs.Args() {
		if err := sendSignal(ctx, id, req); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", id, err))
		} else {
			fmt.Println(id)
		}
	}
	return errors.Join(failures...)
}

const maxTimeout = int64((1<<63-1)/time.Second) - 30

// A pidfd is used only for waiting. Never signal a host PID supplied by the caller.
func sendSignal(ctx context.Context, id string, req request) error {
	c, pid, err := connect(ctx, id)
	if err != nil {
		return err
	}
	defer c.Close()
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err = json.NewEncoder(c).Encode(req); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(35 * time.Second))
	var r reply
	err = json.NewDecoder(io.LimitReader(c, 65536)).Decode(&r)
	if r.Error != "" {
		return errors.New(r.Error)
	}
	if err == nil && req.Op == "kill" && req.Signal != int(unix.SIGKILL) {
		return nil
	}
	// A terminating signal can close the socket before the guest replies.
	deadline := time.Now().Add(time.Duration(req.Timeout+10) * time.Second)
	if err != nil {
		deadline = time.Now().Add(2 * time.Second)
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil && time.Now().Before(deadline) {
		n, e := unix.Poll(poll, 100)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return e
		}
		if n > 0 {
			return nil
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	return errors.New("timed out waiting for instance to exit")
}

func handleManagement(ctx context.Context, c *net.UnixConn, vm *unkernel.VM, info instance, req request, cancelVM context.CancelCauseFunc) {
	enc := json.NewEncoder(c)
	if req.Op == "info" {
		_ = enc.Encode(reply{Instance: info})
		return
	}
	if (req.Op != "kill" && req.Op != "stop") || req.Signal < 1 || req.Signal > 64 || req.Timeout < 0 || int64(req.Timeout) > maxTimeout {
		_ = enc.Encode(reply{Error: "invalid signal request"})
		return
	}
	// Tearing down the VM kills every native binding, including a PID namespace
	// init that would ignore a signal sent by a process in its own namespace.
	force := func() { cancelVM(errKilled) }
	if req.Signal == int(unix.SIGKILL) || (req.Op == "stop" && req.Timeout == 0) {
		_ = enc.Encode(reply{})
		force()
		return
	}
	var timer *time.Timer
	if req.Op == "stop" {
		timer = time.AfterFunc(time.Duration(req.Timeout)*time.Second, force)
		context.AfterFunc(ctx, func() { timer.Stop() })
	}
	c.SetWriteDeadline(time.Now().Add(32 * time.Second))
	sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := vm.Exec(sendCtx, "@kwbox", []string{"signal-init", strconv.Itoa(req.Signal)}, unkernel.ExecOptions{User: "root", Cwd: "/"})
	if err == nil && r.ExitCode != 0 {
		err = fmt.Errorf("signal PID 1 failed (status %d): %s", r.ExitCode, strings.TrimSpace(string(r.Stderr)))
	}
	if err != nil {
		if timer != nil {
			timer.Stop()
		}
		_ = enc.Encode(reply{Error: err.Error()})
		return
	}
	_ = enc.Encode(reply{})
}
