// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"unkernel-host/internal/abi"
)

func normalizeSyscallMountPath(p string) (string, error) {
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
		return "/", nil
	}
	return "/" + strings.Join(parts, "/"), nil
}

func prepareSyscalls(cfg Config) (abi.Syscalls, []MountConfig, bool, bool, error) {
	name := cfg.SyscallNetNS
	calls := abi.Syscalls{Network: name != ""}
	if !calls.Network && len(cfg.SyscallMounts) == 0 {
		return calls, nil, false, false, nil
	}
	if name == "." || name == ".." || len(name) > 255 || strings.ContainsAny(name, "/\x00") {
		return calls, nil, false, false, fmt.Errorf("unkernel: invalid network namespace name %q", name)
	}
	var rootMount *MountConfig
	var nonRoot []MountConfig
	for _, m := range cfg.SyscallMounts {
		target, err := normalizeSyscallMountPath(m.GuestPath)
		if err != nil {
			return calls, nil, false, false, err
		}
		m.GuestPath = target
		if m.HostPath == "" || strings.ContainsRune(m.HostPath, 0) {
			return calls, nil, false, false, errors.New("unkernel: invalid syscall mount source")
		}
		if target == "/" {
			if rootMount != nil {
				return calls, nil, false, false, errors.New("unkernel: duplicate rootfs syscall mount '/'")
			}
			if !m.NativeExec {
				return calls, nil, false, false, errors.New("unkernel: rootfs --syscall-mount / requires native execution (:x or :rx)")
			}
			cp := m
			rootMount = &cp
		} else {
			nonRoot = append(nonRoot, m)
		}
	}
	hasRootFS := rootMount != nil
	rootRO := hasRootFS && rootMount.ReadOnly
	if !hasRootFS && !cfg.NativeOnly && cfg.DisableVsock {
		return calls, nil, false, false, errors.New("unkernel: syscall setup requires vsock")
	}
	var rootlessMap bool
	switch cfg.RootfsIDMap {
	case "", "auto":
		rootlessMap = os.Geteuid() != 0
	case "on":
		rootlessMap = true
	case "off":
		rootlessMap = false
	default:
		return calls, nil, false, false, fmt.Errorf("unkernel: invalid RootfsIDMap %q (expected auto, on, or off)", cfg.RootfsIDMap)
	}
	var direct []MountConfig
	if rootMount != nil {
		direct = append(direct, *rootMount)
	}
	direct = append(direct, nonRoot...)
	for i, m := range direct {
		source, err := filepath.Abs(m.HostPath)
		if err != nil {
			return calls, nil, false, false, err
		}
		calls.Exports = append(calls.Exports, abi.Export{
			ID:          uint64(i + 1),
			Path:        source,
			ReadOnly:    m.ReadOnly,
			NativeExec:  m.NativeExec,
			RootFS:      m.GuestPath == "/",
			RootlessMap: m.GuestPath == "/" && rootlessMap,
		})
	}
	for i, m := range append(direct[:len(direct):len(direct)], cfg.Mounts...) {
		target, err := normalizeSyscallMountPath(m.GuestPath)
		if err != nil {
			return calls, nil, false, false, err
		}
		if target == "/" {
			continue
		}
		for j, parent := range direct {
			if parent.GuestPath == "/" {
				continue
			}
			if i != j && (target == parent.GuestPath || strings.HasPrefix(target, parent.GuestPath+"/")) {
				return calls, nil, false, false, fmt.Errorf("unkernel: %s conflicts with kwfilefs mount %s", target, parent.GuestPath)
			}
		}
	}
	return calls, direct, hasRootFS, rootRO, nil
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
