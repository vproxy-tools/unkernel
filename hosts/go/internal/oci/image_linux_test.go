// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/sys/unix"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func layerTar(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range entries {
		check(t, tw.WriteHeader(&h))
	}
	check(t, tw.Close())
	return buf.Bytes()
}

// The first descriptor is deliberately unavailable. Only the Linux image for
// the current machine can be fetched.
func registryFixture(t *testing.T, corrupt string) (string, digest.Digest) {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	mux := http.NewServeMux()
	put := func(kind, media string, b []byte) v1.Descriptor {
		d := v1.Descriptor{MediaType: media, Digest: digest.FromBytes(b), Size: int64(len(b))}
		var truncated atomic.Bool
		serve := func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", media)
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.Header().Set("Docker-Content-Digest", d.Digest.String())
			if corrupt == "truncated" && media == v1.MediaTypeImageLayerGzip &&
				r.Method == http.MethodGet && !truncated.Swap(true) {
				w.Write(b[:len(b)/2])
				return
			}
			w.Write(b)
		}
		prefix := "/v2/test/" + kind + "/"
		mux.HandleFunc(prefix+d.Digest.String(), serve)
		if media == v1.MediaTypeImageIndex {
			mux.HandleFunc(prefix+"latest", serve)
		}
		return d
	}
	asJSON := func(v any) []byte {
		b, err := json.Marshal(v)
		check(t, err)
		return b
	}
	base := layerTar(t, tar.Header{Name: "keep"}, tar.Header{Name: "deleted"}, tar.Header{Name: "d/lower"})
	top := layerTar(t,
		tar.Header{Name: "d/app", Mode: 06751, Uid: 123, Gid: 456},
		tar.Header{Name: "alias", Typeflag: tar.TypeLink, Linkname: "d/app"},
		tar.Header{Name: "sym", Typeflag: tar.TypeSymlink, Linkname: "alias"},
		tar.Header{Name: "d/.wh..wh..opq"}, tar.Header{Name: ".wh.deleted"})
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := z.Write(top); err != nil {
		t.Fatal(err)
	}
	check(t, z.Close())
	platform := v1.Platform{OS: "linux", Architecture: runtime.GOARCH}
	img := v1.Image{Platform: platform, Config: v1.ImageConfig{User: "123:456"},
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []digest.Digest{digest.FromBytes(base), digest.FromBytes(top)}}}
	if corrupt == "diffID" {
		img.RootFS.DiffIDs[1] = digest.FromString("wrong")
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	check(t, err)
	defer encoder.Close()
	version := specs.Versioned{SchemaVersion: 2}
	manifest := v1.Manifest{Versioned: version, MediaType: v1.MediaTypeImageManifest,
		Config: put("blobs", v1.MediaTypeImageConfig, asJSON(img)),
		Layers: []v1.Descriptor{
			put("blobs", v1.MediaTypeImageLayerZstd, encoder.EncodeAll(base, nil)),
			put("blobs", v1.MediaTypeImageLayerGzip, buf.Bytes()),
		},
	}
	if corrupt == "blob" {
		// Alter only the gzip mtime. The uncompressed diff ID still matches.
		buf.Bytes()[4] ^= 1
	}
	d := put("manifests", manifest.MediaType, asJSON(manifest))
	d.Platform = &platform
	other := d
	other.Digest = digest.FromString("other")
	other.Platform = &v1.Platform{OS: "linux", Architecture: "other"}
	put("manifests", v1.MediaTypeImageIndex, asJSON(v1.Index{Versioned: version,
		MediaType: v1.MediaTypeImageIndex, Manifests: []v1.Descriptor{other, d}}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://") + "/test", d.Digest
}

func TestTruncatedLayer(t *testing.T) {
	name, _ := registryFixture(t, "truncated")
	_, err := Load(t.Context(), name, "always", true)
	check(t, err)
}

func TestImageRoots(t *testing.T) {
	name, want := registryFixture(t, "")
	img, err := Load(t.Context(), name, "always", true)
	check(t, err)
	if img.Digest != want || img.Config.User != "123:456" {
		t.Fatalf("unexpected image %s, user %q", img.Digest, img.Config.User)
	}
	for _, policy := range []string{"never", "missing"} {
		// The local registry only speaks HTTP. Any HTTPS request here fails.
		img, err := Load(t.Context(), name+":latest", policy, false)
		check(t, err)
		root, cleanup, err := img.Root(t.Context(), "/work", false)
		check(t, err)
		defer cleanup()
		_, err = os.Stat(filepath.Join(root, "keep"))
		check(t, err)
		for _, gone := range []string{"deleted", "d/lower", "d/.wh..wh..opq", ".wh.deleted"} {
			if _, err := os.Lstat(filepath.Join(root, gone)); !os.IsNotExist(err) {
				t.Fatalf("whiteout left %s: %v", gone, err)
			}
		}
		app := filepath.Join(root, "d/app")
		info, err := os.Stat(app)
		check(t, err)
		if info.Size() != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			t.Fatalf("unexpected app metadata %v", info)
		}
		var attr [16]byte
		n, err := unix.Getxattr(app, "user.unkernel.cred", attr[:])
		var cred [4]uint32
		if err != nil || n != len(attr) {
			t.Fatalf("guest credential size %d: %v", n, err)
		}
		_, err = binary.Decode(attr[:], binary.NativeEndian, &cred)
		check(t, err)
		if cred != [4]uint32{0x554b4352, 123, 456, 06751} {
			t.Fatalf("guest credentials %v", cred)
		}
		check(t, os.WriteFile(filepath.Join(root, "sym"), []byte("private"), 0600))
		if b, err := os.ReadFile(app); err != nil || string(b) != "private" {
			t.Fatalf("lost hardlink or symlink: %q, %v", b, err)
		}
	}
}

func TestRejectCorruptLayer(t *testing.T) {
	for _, mode := range []string{"blob", "diffID"} {
		t.Run(mode, func(t *testing.T) {
			name, _ := registryFixture(t, mode)
			if _, err := Load(t.Context(), name, "always", true); err == nil {
				t.Fatal("accepted corrupt layer")
			}
			if _, err := Load(t.Context(), name, "never", true); err == nil {
				t.Fatal("published failed pull")
			}
		})
	}
}

func TestLayerPaths(t *testing.T) {
	dir := t.TempDir()
	check(t, os.WriteFile(filepath.Join(dir, "outside"), []byte("keep"), 0600))
	check(t, os.Mkdir(filepath.Join(dir, "root"), 0700))
	root, err := os.OpenRoot(filepath.Join(dir, "root"))
	check(t, err)
	defer root.Close()
	check(t, root.Symlink("..", "up"))
	for _, h := range []tar.Header{
		{Name: "../outside"}, {Name: "up/outside"}, {Name: "up/.wh.outside"},
		{Name: "bad", Typeflag: tar.TypeLink, Linkname: "../outside"},
	} {
		b := layerTar(t, h)
		if err := unpack(t.Context(), root, dir, bytes.NewReader(b), v1.MediaTypeImageLayer, digest.FromBytes(b)); err == nil {
			t.Errorf("accepted %q", h.Name)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "outside")); err != nil || string(b) != "keep" {
		t.Fatalf("outside file changed: %q, %v", b, err)
	}
}
