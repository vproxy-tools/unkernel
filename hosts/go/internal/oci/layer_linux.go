// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package oci

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/sys/unix"
)

const credName = "user.unkernel.cred"

// Match rootless_cred in hosts/syscall/file/posix.c. Never install guest
// owners, capabilities or set-id bits in the host filesystem.
func credentials(file *os.File, h *tar.Header) error {
	if h.Uid < 0 || h.Gid < 0 || uint64(h.Uid) >= 1<<32-1 || uint64(h.Gid) >= 1<<32-1 {
		return fmt.Errorf("invalid owner %d:%d", h.Uid, h.Gid)
	}
	mode := uint32(h.Mode & 07777)
	host := os.FileMode(0600)
	if h.Typeflag == tar.TypeDir || mode&0111 != 0 {
		host |= 0100
	}
	if err := file.Chmod(host); err != nil {
		return err
	}
	var cred []byte
	for _, v := range []uint32{0x554b4352, uint32(h.Uid), uint32(h.Gid), mode} {
		cred = binary.NativeEndian.AppendUint32(cred, v)
	}
	if err := unix.Fsetxattr(int(file.Fd()), credName, cred, 0); err != nil {
		return fmt.Errorf("OCI cache needs user xattrs: %w", err)
	}
	return nil
}

func unpack(ctx context.Context, root *os.Root, dir string, r io.Reader, mediaType string, id digest.Digest) error {
	if err := id.Validate(); err != nil {
		return err
	}
	switch mediaType {
	case v1.MediaTypeImageLayer, "application/vnd.docker.image.rootfs.diff.tar":
	case v1.MediaTypeImageLayerGzip, "application/vnd.docker.image.rootfs.diff.tar.gzip":
		z, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer z.Close()
		r = z
	case v1.MediaTypeImageLayerZstd:
		z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
		if err != nil {
			return err
		}
		defer z.Close()
		r = z
	default:
		return fmt.Errorf("unsupported layer type %q", mediaType)
	}
	// Whiteouts affect lower layers only, even when they appear last in
	// the tar. Verify the uncompressed diff ID before either pass.
	f, err := os.CreateTemp(dir, ".layer-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	verifier := id.Verifier()
	if _, err = io.Copy(io.MultiWriter(f, verifier), r); err != nil {
		return err
	}
	if !verifier.Verified() {
		return fmt.Errorf("layer diff ID mismatch: expected %s", id)
	}
	for _, whiteouts := range []bool{true, false} {
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		tr := tar.NewReader(f)
		for {
			if err = ctx.Err(); err != nil {
				return err
			}
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			name := filepath.Clean(h.Name)
			if !filepath.IsLocal(h.Name) || (name == "." && h.Typeflag != tar.TypeDir) {
				return fmt.Errorf("invalid layer path %q", h.Name)
			}
			dir, base := filepath.Split(name)
			white := strings.HasPrefix(base, ".wh.")
			if white != whiteouts {
				continue
			}
			if white {
				err = whiteout(root, dir, base)
			} else {
				err = extract(root, name, h, tr)
			}
			if err != nil {
				return fmt.Errorf("%s: %w", h.Name, err)
			}
		}
	}
	return nil
}

func whiteout(root *os.Root, dir, base string) error {
	if base != ".wh..wh..opq" {
		target := strings.TrimPrefix(base, ".wh.")
		if target == "" || target == "." || target == ".." {
			return fmt.Errorf("invalid whiteout %q", base)
		}
		return root.RemoveAll(filepath.Join(dir, target))
	}
	dir = filepath.Clean(dir)
	info, err := root.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return root.RemoveAll(dir)
	}
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err = root.RemoveAll(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func extract(root *os.Root, name string, h *tar.Header, r io.Reader) error {
	if err := root.MkdirAll(filepath.Dir(name), 0755); err != nil {
		return err
	}
	info, err := root.Lstat(name)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if info != nil && !(info.IsDir() && h.Typeflag == tar.TypeDir) {
		if err = root.RemoveAll(name); err != nil {
			return err
		}
	}
	var f *os.File
	switch h.Typeflag {
	case tar.TypeDir:
		if err = root.MkdirAll(name, 0700); err != nil {
			return err
		}
		f, err = root.Open(name)
	case tar.TypeReg:
		f, err = root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	case tar.TypeSymlink:
		// Absolute guest links are valid. os.Root confines subsequent writes.
		return root.Symlink(h.Linkname, name)
	case tar.TypeLink:
		if !filepath.IsLocal(h.Linkname) {
			return fmt.Errorf("invalid link target %q", h.Linkname)
		}
		return root.Link(h.Linkname, name)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		// kwinit mounts devtmpfs. Never create devices on the host.
		if strings.HasPrefix(name, "dev/") {
			return nil
		}
		fallthrough
	default:
		return fmt.Errorf("unsupported tar entry type %q", h.Typeflag)
	}
	if err != nil {
		return err
	}
	if h.Typeflag == tar.TypeReg {
		_, err = io.Copy(f, r)
	}
	if err == nil {
		err = credentials(f, h)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return root.Chtimes(name, h.ModTime, h.ModTime)
}
