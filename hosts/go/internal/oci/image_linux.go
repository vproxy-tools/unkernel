// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

// Package oci resolves Linux images for the local CPU and prepares private
// kwfilefs roots. Only completed, digest-verified images enter the cache.
package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/oci"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry"
	"oras.land/oras-go/v2/registry/remote"
)

type Image struct {
	Digest digest.Digest
	Config v1.ImageConfig
	dir    string
}

func reference(name string) (registry.Reference, error) {
	first, rest, slash := strings.Cut(name, "/")
	switch {
	case !slash:
		name = "docker.io/library/" + name
	case first != "localhost" && !strings.ContainsAny(first, ".:"):
		name = "docker.io/" + name
	case first == "docker.io" && !strings.Contains(rest, "/"):
		name = "docker.io/library/" + rest
	}
	ref, err := registry.ParseReference(name)
	ref.Reference = ref.ReferenceOrDefault()
	return ref, err
}

func CacheDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "unkernel", "oci")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("%s must be a private directory (0700)", dir)
	}
	return dir, nil
}

func Load(ctx context.Context, name, policy string, plainHTTP bool) (img *Image, err error) {
	// A redirect to object storage may contain a temporary signature.
	defer func() {
		var e *url.Error
		if errors.As(err, &e) {
			if base, _, ok := strings.Cut(e.URL, "?"); ok {
				err = fmt.Errorf("%s %s: %w", e.Op, base, e.Err)
			}
		}
	}()
	ref, err := reference(name)
	if err != nil {
		return nil, err
	}
	cache, err := CacheDir()
	if err != nil {
		return nil, err
	}
	alias := filepath.Join(cache, "ref-"+runtime.GOARCH+"-"+digest.FromString(ref.String()).Encoded())
	if policy != "always" {
		if policy != "never" && policy != "missing" {
			return nil, fmt.Errorf("unknown pull policy %q", policy)
		}
		data, err := os.ReadFile(alias)
		if err == nil {
			return cached(cache, digest.Digest(data))
		}
		if !os.IsNotExist(err) {
			return nil, err
		}
		if policy == "never" {
			return nil, fmt.Errorf("%s is not cached for linux/%s", ref.String(), runtime.GOARCH)
		}
	}
	repo, err := remote.NewRepository(ref.Registry + "/" + ref.Repository)
	if err != nil {
		return nil, err
	}
	repo.PlainHTTP = plainHTTP
	var opts oras.FetchBytesOptions
	opts.TargetPlatform = &v1.Platform{OS: "linux", Architecture: runtime.GOARCH}
	desc, raw, err := oras.FetchBytes(ctx, repo, ref.Reference, opts)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", ref.String(), err)
	}
	if img, e := cached(cache, desc.Digest); e == nil {
		return img, writeRef(alias, desc.Digest)
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	var manifest v1.Manifest
	if err = json.Unmarshal(raw, &manifest); err != nil {
		return nil, err
	}
	if manifest.SchemaVersion != 2 || manifest.Config.Size < 0 || manifest.Config.Size > 4<<20 {
		return nil, errors.New("invalid OCI image manifest")
	}
	config, err := content.FetchAll(ctx, repo, manifest.Config)
	if err != nil {
		return nil, err
	}
	var spec v1.Image
	if err = json.Unmarshal(config, &spec); err != nil {
		return nil, err
	}
	if spec.OS != "linux" || spec.Architecture != runtime.GOARCH {
		return nil, fmt.Errorf("expected linux/%s, got %s/%s", runtime.GOARCH, spec.OS, spec.Architecture)
	}
	if spec.RootFS.Type != "layers" || len(spec.RootFS.DiffIDs) != len(manifest.Layers) {
		return nil, errors.New("OCI rootfs layers do not match config")
	}
	tmp, err := os.MkdirTemp(cache, ".pull-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, "rootfs")
	if err = os.Mkdir(path, 0755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	blobs, err := oci.NewStorage(cache)
	if err != nil {
		return nil, err
	}
	for i, layer := range manifest.Layers {
		if err = fetchLayer(ctx, blobs, repo, layer); err != nil {
			return nil, fmt.Errorf("fetch %s: %w", layer.Digest, err)
		}
		r, err := blobs.Fetch(ctx, layer)
		if err != nil {
			return nil, err
		}
		err = unpack(ctx, root, tmp, r, layer.MediaType, spec.RootFS.DiffIDs[i])
		r.Close()
		if err != nil {
			return nil, fmt.Errorf("unpack %s: %w", layer.Digest, err)
		}
	}
	if err = os.WriteFile(filepath.Join(tmp, "config.json"), config, 0600); err != nil {
		return nil, err
	}
	// Concurrent pulls publish by rename. A populated directory cannot be
	// replaced by another rename, so it is safe to use the winner's copy.
	if err = os.Rename(tmp, filepath.Join(cache, desc.Digest.String())); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	img, err = cached(cache, desc.Digest)
	if err != nil {
		return nil, err
	}
	return img, writeRef(alias, desc.Digest)
}

func cached(cache string, id digest.Digest) (*Image, error) {
	if err := id.Validate(); err != nil {
		return nil, err
	}
	dir := filepath.Join(cache, id.String())
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	var spec v1.Image
	if err = json.Unmarshal(data, &spec); err != nil {
		return nil, err
	}
	if spec.OS != "linux" || spec.Architecture != runtime.GOARCH {
		return nil, fmt.Errorf("incompatible cached platform %s/%s", spec.OS, spec.Architecture)
	}
	return &Image{id, spec.Config, dir}, nil
}

func writeRef(path string, id digest.Digest) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ref-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(id.String())
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func fetchLayer(ctx context.Context, store *oci.Storage, repo *remote.Repository, d v1.Descriptor) error {
	if ok, err := store.Exists(ctx, d); err != nil || ok {
		return err
	}
	// A registry or CDN may close the stream mid-layer. Retry only a
	// truncated download. Push verifies size and digest on every attempt.
	for attempt := 1; ; attempt++ {
		r, err := repo.Fetch(ctx, d)
		if err == nil {
			err = store.Push(ctx, d, r)
			r.Close()
		}
		if errors.Is(err, errdef.ErrAlreadyExists) {
			return nil
		}
		if attempt == 3 || ctx.Err() != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
	}
}
