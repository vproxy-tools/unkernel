// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"unkernel-host/internal/abi"
)

func prepareSyscalls(cfg Config) (abi.Syscalls, []MountConfig, error) {
	name := cfg.SyscallNetNS
	calls := abi.Syscalls{Network: name != ""}
	if !calls.Network && len(cfg.SyscallMounts) == 0 {
		return calls, nil, nil
	}
	if cfg.DisableVsock {
		return calls, nil, errors.New("unkernel: syscall setup requires vsock")
	}
	if name == "." || name == ".." || len(name) > 255 || strings.ContainsAny(name, "/\x00") {
		return calls, nil, fmt.Errorf("unkernel: invalid network namespace name %q", name)
	}
	direct := append([]MountConfig(nil), cfg.SyscallMounts...)
	for i, m := range direct {
		target, err := normalizeGuestMountPath(m.GuestPath)
		if err != nil {
			return calls, nil, err
		}
		direct[i].GuestPath = target
		if m.HostPath == "" || strings.ContainsRune(m.HostPath, 0) {
			return calls, nil, errors.New("unkernel: invalid syscall mount source")
		}
		source, err := filepath.Abs(m.HostPath)
		if err != nil {
			return calls, nil, err
		}
		calls.Exports = append(calls.Exports, abi.Export{
			ID: uint64(i + 1), Path: source, ReadOnly: m.ReadOnly, NativeExec: m.NativeExec,
		})
	}
	for i, m := range append(direct[:len(direct):len(direct)], cfg.Mounts...) {
		target, err := normalizeGuestMountPath(m.GuestPath)
		if err != nil {
			return calls, nil, err
		}
		for j, parent := range direct {
			if i != j && (target == parent.GuestPath || strings.HasPrefix(target, parent.GuestPath+"/")) {
				return calls, nil, fmt.Errorf("unkernel: %s conflicts with kwfilefs mount %s", target, parent.GuestPath)
			}
		}
	}
	return calls, direct, nil
}

func (v *VM) setupSyscalls(ctx context.Context, name string) error {
	run := func(args ...string) error {
		res, err := v.Exec(ctx, "/usr/bin/kwbox", args, ExecOptions{User: "root"})
		if err != nil {
			return fmt.Errorf("unkernel: %s: %w", args[0], err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("unkernel: %s failed (exit=%d): %s", args[0], res.ExitCode,
				strings.TrimSpace(string(res.Stderr)+string(res.Stdout)))
		}
		return nil
	}
	if name != "" {
		if err := run("syscall-netns", name); err != nil {
			return err
		}
	}
	for i, m := range v.direct {
		args := []string{"syscall-mount", strconv.Itoa(i + 1), m.GuestPath}
		if m.ReadOnly {
			args = append(args, "ro")
		}
		if err := run(args...); err != nil {
			return err
		}
	}
	return nil
}
