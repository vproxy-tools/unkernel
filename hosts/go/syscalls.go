// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

// IsRoot reports whether a mount selects the guest root after normalization.
func (m MountConfig) IsRoot() bool {
	target, err := normalizeSyscallMountPath(m.GuestPath)
	return err == nil && target == "/"
}

func nativeLibraries(specs []string) ([]abi.NativeLib, error) {
	var libs []abi.NativeLib
	for _, spec := range specs {
		value, remove := strings.CutPrefix(spec, "-")
		if remove && value == "" {
			value = "/"
		}
		volume := filepath.VolumeName(value)
		host, target, mapped := strings.Cut(value[len(volume):], ":")
		host = volume + host
		if host == "" || strings.IndexByte(spec, 0) >= 0 {
			return nil, fmt.Errorf("unkernel: invalid native-lib %q", spec)
		}
		if !filepath.IsAbs(host) {
			abs, err := filepath.Abs(host)
			if err != nil {
				return nil, err
			}
			host = abs
		}
		if !mapped {
			target = filepath.ToSlash(strings.TrimPrefix(host, filepath.VolumeName(host)))
		}
		// ld.so expands tokens and splits search paths on ':' and ';'.
		target, err := normalizeSyscallMountPath(target)
		if err != nil || (target == "/" && !remove) || strings.ContainsAny(target, ":;$") {
			return nil, fmt.Errorf("unkernel: invalid native-lib target in %q", spec)
		}
		if remove {
			// Cancel earlier mappings before opening any host directories.
			// Keep the exclusion for implicit host lookups, even if a later
			// entry explicitly maps this directory again.
			libs = slices.DeleteFunc(libs, func(lib abi.NativeLib) bool {
				return target == "/" || lib.Target == target || strings.HasPrefix(lib.Target, target+"/")
			})
			host = ""
		} else if slices.ContainsFunc(libs, func(lib abi.NativeLib) bool {
			return lib.Host != "" && lib.Target == target
		}) {
			return nil, fmt.Errorf("unkernel: duplicate native-lib target %q", target)
		}
		libs = append(libs, abi.NativeLib{Host: host, Target: target})
	}
	return libs, nil
}

func prepareSyscalls(cfg *Config, temp *temporaryRoot) (abi.Syscalls, []MountConfig, error) {
	name := cfg.SyscallNetNS
	var calls abi.Syscalls
	if cfg.HostNet != "" {
		if name != "" && cfg.HostNet != "netns:"+name {
			return calls, nil, errors.New("unkernel: conflicting HostNet and SyscallNetNS")
		}
		if cfg.HostNet != "init" {
			var ok bool
			name, ok = strings.CutPrefix(cfg.HostNet, "netns:")
			if !ok || name == "" {
				return calls, nil, errors.New("unkernel: expected HostNet init or netns:NAME")
			}
		}
	}
	if name != "" {
		cfg.SyscallNetNS = name
		cfg.HostNet = "netns:" + name
	}
	calls.Network = cfg.HostNet != ""
	if name == "." || name == ".." || len(name) > 255 || strings.ContainsAny(name, "/\x00") {
		return calls, nil, fmt.Errorf("unkernel: invalid network namespace name %q", name)
	}
	var rootMount *MountConfig
	var nonRoot []MountConfig
	for _, m := range cfg.SyscallMounts {
		target, err := normalizeSyscallMountPath(m.GuestPath)
		if err != nil {
			return calls, nil, err
		}
		m.GuestPath = target
		if m.Tmpfs {
			if m.HostPath != "" || target == "/" {
				return calls, nil, errors.New("unkernel: tmpfs requires a non-root mount without a source")
			}
		} else if m.TmpfsBackend != "" || m.TmpfsExec != "" {
			return calls, nil, errors.New("unkernel: tmpfs options require a tmpfs mount")
		} else if m.HostPath == "" || strings.ContainsRune(m.HostPath, 0) {
			return calls, nil, errors.New("unkernel: invalid syscall mount source")
		}
		if target == "/" {
			if rootMount != nil {
				return calls, nil, errors.New("unkernel: duplicate rootfs syscall mount '/'")
			}
			if cfg.NativeOnly && !m.NativeExec {
				return calls, nil, errors.New("unkernel: NativeOnly rootfs --syscall-mount / requires native execution (:x or :rx)")
			}
			cp := m
			rootMount = &cp
		} else {
			nonRoot = append(nonRoot, m)
		}
	}
	if err := cfg.resolveBoot(rootMount); err != nil {
		return calls, nil, err
	}
	if len(cfg.NativeLibs) > 0 {
		if cfg.NativeOnly || runtime.GOOS != "linux" {
			return calls, nil, errors.New("unkernel: native-lib requires Hybrid mode on Linux")
		}
		libs, err := nativeLibraries(cfg.NativeLibs)
		if err != nil {
			return calls, nil, err
		}
		calls.NativeLibs = libs
	}
	// kwboot reserves three additional slots for temporary mounts.
	if len(nonRoot) > 64 || len(cfg.Mounts) > 64 {
		return calls, nil, errors.New("unkernel: too many mounts (maximum 64 per type plus root)")
	}
	if err := cfg.resolveTmpfs(); err != nil {
		return calls, nil, err
	}
	customTmpfs := cfg.TmpfsBackend == "host" || cfg.TmpfsExec != ""
	if !calls.Network && len(cfg.SyscallMounts) == 0 && len(calls.NativeLibs) == 0 && !customTmpfs {
		return calls, nil, nil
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
		return calls, nil, fmt.Errorf("unkernel: invalid RootfsIDMap %q (expected auto, on, or off)", cfg.RootfsIDMap)
	}
	for i, m := range append(nonRoot[:len(nonRoot):len(nonRoot)], cfg.Mounts...) {
		target, err := normalizeSyscallMountPath(m.GuestPath)
		if err != nil {
			return calls, nil, err
		}
		if target == "/" {
			continue
		}
		for j, parent := range nonRoot {
			if i != j && (target == parent.GuestPath || strings.HasPrefix(target, parent.GuestPath+"/")) {
				return calls, nil, fmt.Errorf("unkernel: %s conflicts with kwfilefs mount %s", target, parent.GuestPath)
			}
		}
	}
	var direct []MountConfig
	if rootMount != nil {
		direct = append(direct, *rootMount)
	}
	// Guest defaults are already provided by init, including custom
	// system boots which do not use the kwbox handshake.
	if customTmpfs {
		defaults, err := temporaryMounts(*cfg, nonRoot)
		if err != nil {
			return calls, nil, err
		}
		direct = append(direct, defaults...)
	}
	direct = append(direct, nonRoot...)
	for i := range direct {
		m := &direct[i]
		if m.Tmpfs {
			if m.TmpfsBackend == "" {
				m.TmpfsBackend = cfg.TmpfsBackend
			}
			backend, err := tmpfsBackend(m.TmpfsBackend, cfg.NativeOnly)
			if err != nil {
				return calls, nil, err
			}
			m.TmpfsBackend = backend
			if m.TmpfsExec == "" {
				m.TmpfsExec = cfg.TmpfsExec
			}
			if m.TmpfsExec == "" {
				m.TmpfsExec = "auto"
			}
			if err := cfg.checkTmpfsExec(m.TmpfsExec); err != nil {
				return calls, nil, err
			}
			if backend == "guest" {
				if m.TmpfsExec == "native" {
					calls.NativeStage = true
				}
				continue
			}
			if err := temp.prepare(*cfg, m, i+1); err != nil {
				return calls, nil, fmt.Errorf("unkernel: prepare temporary filesystem: %w", err)
			}
		}
		source, err := filepath.Abs(m.HostPath)
		if err != nil {
			return calls, nil, err
		}
		calls.Exports = append(calls.Exports, abi.Export{
			ID:          uint64(i + 1),
			Path:        source,
			ReadOnly:    m.ReadOnly,
			NativeExec:  m.NativeExec,
			RootFS:      m.GuestPath == "/",
			RootlessMap: m.RootlessMap || (m.GuestPath == "/" && rootlessMap),
		})
	}
	if len(calls.NativeLibs) > 0 && !calls.NativeStage &&
		!slices.ContainsFunc(calls.Exports, func(e abi.Export) bool { return e.NativeExec }) {
		return calls, nil, errors.New("unkernel: native-lib requires a native executable mount (:x, :rx or native tmpfs)")
	}
	return calls, direct, nil
}
