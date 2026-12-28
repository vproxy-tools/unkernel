// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package oci

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Root gives each VM its own tree, including when a container entrypoint
// changes users or initializes a database. Keep the image cache immutable.
func (i *Image) Root(ctx context.Context, workdir string, hostNet bool) (string, func(), error) {
	dir, err := os.MkdirTemp(filepath.Dir(i.dir), "run-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	dst := filepath.Join(dir, "rootfs")
	if err = prepare(ctx, filepath.Join(i.dir, "rootfs"), dst, workdir, hostNet); err != nil {
		cleanup()
		return "", nil, err
	}
	return dst, cleanup, nil
}

func prepare(ctx context.Context, src, dst, workdir string, hostNet bool) error {
	// GNU cp keeps hard links and guest credentials. Request xattr explicitly
	// so a failure to preserve it cannot silently turn all owners into root.
	cmd := exec.CommandContext(ctx, "cp", "-a", "--preserve=xattr", "--reflink=auto", "--", src, dst)
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("copy rootfs: %w: %s", err, b)
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, dir := range []string{"dev", "proc", "sys", "tmp", "run", "etc", strings.TrimPrefix(filepath.Clean(workdir), "/")} {
		if dir == "" {
			continue
		}
		if err = root.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	// Replace the leaf instead of writing through an image-owned symlink or
	// hard link. NAT binds over this file, host mode uses the host resolver.
	var data []byte
	if hostNet {
		data, err = os.ReadFile("/etc/resolv.conf")
		if err != nil {
			return err
		}
	}
	const resolv = "etc/resolv.conf"
	if err = root.Remove(resolv); err != nil && !os.IsNotExist(err) {
		return err
	}
	return root.WriteFile(resolv, data, 0644)
}
