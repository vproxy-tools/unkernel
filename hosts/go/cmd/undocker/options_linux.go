// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
	unkernel "unkernel-host"
	"unkernel-host/internal/mountspec"
	"unkernel-host/internal/oci"
)

var validName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")

func commandFlags(fs *flag.FlagSet, env *[]string, user, cwd *string) {
	fs.StringVar(user, "user", "", "guest USER[:GROUP] (names or numbers)")
	fs.StringVar(user, "u", "", "alias for --user")
	fs.StringVar(cwd, "workdir", "", "absolute guest working directory")
	fs.StringVar(cwd, "w", "", "alias for --workdir")
	set := func(v string) error {
		k, _, ok := strings.Cut(v, "=")
		if k == "" || strings.ContainsAny(k, " \t\n\r") || strings.ContainsRune(v, 0) {
			return errors.New("invalid environment variable")
		}
		if !ok {
			if value, exists := os.LookupEnv(k); exists {
				v += "=" + value
			}
		}
		*env = append(*env, v)
		return nil
	}
	fs.Func("env", "set KEY[=VALUE] or import from the host (repeatable)", set)
	fs.Func("e", "alias for --env", set)
	fs.Func("env-file", "read KEY[=VALUE] lines from FILE (repeatable)", func(file string) error {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			line := strings.TrimLeft(s.Text(), " \t")
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := set(line); err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
		}
		return s.Err()
	})
}

// Later entries override earlier ones. A bare key missing on the host
// explicitly removes the inherited image value.
func mergeEnv(base, overrides []string) []string {
	var result []string
	index := make(map[string]int)
	for _, group := range [][]string{base, overrides} {
		for _, v := range group {
			key, _, ok := strings.Cut(v, "=")
			if !ok {
				v = ""
			}
			if i, found := index[key]; found {
				result[i] = v
			} else {
				index[key] = len(result)
				result = append(result, v)
			}
		}
	}
	return slices.DeleteFunc(result, func(v string) bool { return v == "" })
}

type mount = mountspec.Spec

func (o *options) addMount(m mount) error {
	if !filepath.IsAbs(m.Target) || strings.ContainsAny(m.Target, "\x00,\t \n\r") ||
		slices.Contains(strings.Split(m.Target, "/"), "..") || filepath.Clean(m.Target) == "/" {
		return fmt.Errorf("invalid mount target %q", m.Target)
	}
	m.Target = filepath.Clean(m.Target)
	for _, previous := range o.mounts {
		if previous.Target == m.Target {
			return fmt.Errorf("duplicate mount target %q", m.Target)
		}
	}
	switch m.Kind {
	case "bind":
		if m.Source == "" {
			return errors.New("bind mount requires a source directory")
		}
	case "volume":
		if !validName.MatchString(m.Source) {
			return errors.New("volume requires a valid name")
		}
	case "tmpfs":
		if m.Source != "" {
			return errors.New("tmpfs does not accept a source")
		}
	default:
		return fmt.Errorf("unsupported mount type %q", m.Kind)
	}
	o.mounts = append(o.mounts, m)
	return nil
}

func (o *options) mount(v string) error {
	m, err := mountspec.Parse(v)
	if err != nil {
		return err
	}
	return o.addMount(m)
}

func (o *options) volume(v string) error {
	a := strings.Split(v, ":")
	if len(a) < 2 || len(a) > 3 || (len(a) == 3 && a[2] != "ro" && a[2] != "rw") {
		return errors.New("expected HOST_DIR:/guest/path[:ro|rw]")
	}
	return o.addMount(mount{Kind: "bind", Source: a[0], Target: a[1], ReadOnly: len(a) == 3 && a[2] == "ro"})
}

func (o *options) prepareMounts(root string) error {
	for _, m := range o.mounts {
		c := unkernel.MountConfig{HostPath: m.Source, GuestPath: m.Target, ReadOnly: m.ReadOnly, RootlessMap: true}
		switch m.Kind {
		case "volume":
			dir, err := volumeDir(root, m.Source, m.Target)
			if err != nil {
				return err
			}
			c.HostPath = dir
		case "bind":
			st, err := os.Stat(m.Source)
			if err != nil {
				return err
			}
			if !st.IsDir() {
				return fmt.Errorf("bind source %q must be a directory", m.Source)
			}
		case "tmpfs":
			c.Tmpfs = true
			c.TmpfsBackend = m.Backend
			c.TmpfsExec = m.Exec
		}
		o.cfg.SyscallMounts = append(o.cfg.SyscallMounts, c)
	}
	return nil
}

// Initialize a named volume once from the image directory, including guest
// credentials. Pin the source with os.Root before handing it to cp.
func volumeDir(root, name, target string) (string, error) {
	cache, err := oci.CacheDir()
	if err != nil {
		return "", err
	}
	parent := filepath.Join(cache, "volumes")
	if err = os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	dir := filepath.Join(parent, name)
	if st, e := os.Lstat(dir); e == nil {
		if !st.IsDir() {
			return "", fmt.Errorf("invalid volume %q", name)
		}
		return dir, nil
	} else if !os.IsNotExist(e) {
		return "", e
	}
	tmp, err := os.MkdirTemp(parent, ".volume-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	r, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer r.Close()
	src, err := r.Open(strings.TrimPrefix(target, "/"))
	if err == nil {
		defer src.Close()
		st, err := src.Stat()
		if err != nil {
			return "", err
		}
		if !st.IsDir() {
			return "", fmt.Errorf("volume target %q must be a directory", target)
		}
		cmd := exec.Command("cp", "-a", "--preserve=xattr", "--reflink=auto", "--", "/proc/self/fd/3/.", tmp)
		cmd.ExtraFiles = []*os.File{src}
		if output, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("initialize volume: %w: %s", err, output)
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, dir, unix.RENAME_NOREPLACE); err != nil && !errors.Is(err, unix.EEXIST) {
		return "", err
	}
	return dir, nil
}
