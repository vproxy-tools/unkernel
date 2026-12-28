// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"unkernel-host/internal/netdev"
	"unkernel-host/internal/netdev/nat"
	"unkernel-host/internal/netdev/webtransport"
	vm "unkernel-host/internal/runtime"
)

func TestXDPBackends(t *testing.T) {
	root := os.Getenv("UK_XDP_BUILD")
	if root == "" {
		t.Skip("set UK_XDP_BUILD to the Native build directory")
	}
	prefix := "vmlinux"
	if runtime.GOARCH == "amd64" {
		prefix += "-hybrid"
	}
	for _, backend := range []string{"nat", "wt"} {
		t.Run(backend, func(t *testing.T) {
			var server *wslNetServer
			if backend == "wt" {
				server = startWSLNetServer(t, buildLinuxNetServer(t), fmt.Sprintf("kwxdp%d", os.Getpid()), 14435, "10.20.0.1/24", "", 0)
				defer server.Stop()
			}
			for i, suffix := range []string{"", "-smp"} {
				t.Run(fmt.Sprintf("cpus%d", i+1), func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
					defer cancel()
					var dev NetDevice
					var err error
					if backend == "wt" {
						dev, err = webtransport.New(WebTransportConfig{URL: server.info.URL, CertHash: server.info.CertHash})
					} else {
						dev, err = nat.New(NATConfig{})
					}
					if err != nil {
						t.Fatal(err)
					}
					var out bytes.Buffer
					v, err := vm.Start(ctx, vm.Options{
						CPUs: uint32(i + 1), MemoryBytes: 512 << 20,
						KernelPath: filepath.Join(root, prefix+suffix+".elf"),
						InitrdPath: filepath.Join(root, "base.cpio"),
						Cmdline:    "console=hvc0 rdinit=/usr/bin/kwtest -- xdp-" + backend,
						ConsoleOut: &out, BeforeBoot: func(v *vm.VM) { netdev.NewHost(v, dev) },
					})
					if err != nil {
						dev.Close()
						t.Fatal(err)
					}
					r, err := v.Wait(ctx)
					v.Close()
					if err != nil || r.Err != nil || r.Code != 0 || !bytes.Contains(out.Bytes(), []byte("XDP ARP pass, drop and detach OK")) {
						t.Fatalf("%v %+v\n%s", err, r, out.Bytes())
					}
				})
			}
		})
	}
}
