// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A single private root bounds all temporary exports of one VM. It is
// never itself exported. Closing its last reference drops the mount.
type temporaryRoot struct {
	dir  *os.File
	path string
}

func (t *temporaryRoot) close() {
	if t.dir != nil {
		_ = t.dir.Close()
	} else if t.path != "" {
		_ = os.RemoveAll(t.path)
	}
	*t = temporaryRoot{}
}

func tmpfsBackend(name string, native bool) (string, error) {
	switch name {
	case "", "auto":
		if native {
			return "host", nil
		}
		return "guest", nil
	case "host", "guest":
		return name, nil
	default:
		return "", fmt.Errorf("unkernel: invalid tmpfs backend %q (expected auto, host or guest)", name)
	}
}

func (cfg *Config) checkTmpfsExec(mode string) error {
	switch mode {
	case "", "auto", "native", "noexec":
	case "emu":
		if cfg.NativeOnly {
			return fmt.Errorf("unkernel: native-only cannot run emulated programs")
		}
	default:
		return fmt.Errorf("unkernel: invalid tmpfs execution policy %q (expected auto, native, emu or noexec)", mode)
	}
	return nil
}

func (cfg *Config) resolveTmpfs() error {
	if cfg.TmpfsExec == "host" || cfg.TmpfsExec == "shmem" {
		if cfg.TmpfsBackend != "" {
			return fmt.Errorf("unkernel: specify only one tmpfs backend")
		}
		cfg.TmpfsBackend = cfg.TmpfsExec
		if cfg.TmpfsBackend == "shmem" {
			cfg.TmpfsBackend = "guest"
		}
		cfg.TmpfsExec = ""
	}
	if err := cfg.checkTmpfsExec(cfg.TmpfsExec); err != nil {
		return err
	}
	var err error
	cfg.TmpfsBackend, err = tmpfsBackend(cfg.TmpfsBackend, cfg.NativeOnly)
	return err
}

// Install default parents first so an explicit submount (including a 9p
// mount added after boot) remains reachable through the temporary export.
func temporaryMounts(cfg Config, mounts []MountConfig) ([]MountConfig, error) {
	targets := []string{"/tmp", "/run", "/dev/shm"}
	var defaults []MountConfig
	explicit := append(mounts[:len(mounts):len(mounts)], cfg.Mounts...)
next:
	for _, target := range targets {
		for _, m := range explicit {
			path, err := normalizeSyscallMountPath(m.GuestPath)
			if err != nil {
				return nil, err
			}
			if path == target || strings.HasPrefix(target, path+"/") {
				continue next
			}
		}
		defaults = append(defaults, MountConfig{GuestPath: target, Tmpfs: true})
	}
	return defaults, nil
}

func (t *temporaryRoot) prepare(cfg Config, m *MountConfig, id int) error {
	if t.path == "" {
		if err := t.open(cfg.MemoryMiB); err != nil {
			return err
		}
	}
	path := filepath.Join(t.path, strconv.Itoa(id))
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	mode := os.ModeSticky | 0777
	if m.GuestPath == "/run" {
		mode = 0755
		if err := os.Mkdir(filepath.Join(path, "lock"), 0755); err != nil {
			return err
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	m.HostPath, m.NativeExec, m.RootlessMap = path, m.TmpfsExec == "native" || m.TmpfsExec == "auto", true
	return nil
}
