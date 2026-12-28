// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package netdev

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	vm "unkernel-host/internal/runtime"
)

// The same L2 requests as the desktop and iOS fixtures. The Device API
// reports full sends and filters runt frames before they reach the driver.
type xdpPeer struct {
	caps    int64
	deliver func([]byte)
	sent    [][]byte
}

func (p *xdpPeer) MAC() [6]byte          { return [6]byte{2, 0, 0, 0, 0, 1} }
func (p *xdpPeer) InitCaps() int64       { return p.caps }
func (p *xdpPeer) Attach(f func([]byte)) { p.deliver = f }
func (p *xdpPeer) Close() error          { return nil }

func (p *xdpPeer) Send(f []byte) {
	if len(f) < 22 || f[12] != 0x88 {
		return
	}
	switch f[13] {
	case 0xb5:
		if f[17] == 4 {
			p.deliver(f[22:])
			return
		}
		f[5], f[11], f[13] = 1, 2, 0xb6
		p.deliver(f)
	case 0xb6:
		p.sent = append(p.sent, f)
	}
}

func TestXDPDevice(t *testing.T) {
	root := os.Getenv("UK_XDP_BUILD")
	if root == "" {
		t.Skip("set UK_XDP_BUILD to the absolute Native build directory")
	}
	prefix := "vmlinux"
	if runtime.GOARCH == "amd64" {
		prefix += "-hybrid"
	}
	for i, suffix := range []string{"", "-smp"} {
		for _, caps := range []int64{0, InitCapsFlag | 1500, InitCapsFlag | InitFlagSG | InitFlagHWCSUM | InitFlagRXCSUM | 1500} {
			t.Run(fmt.Sprintf("cpus%d-caps%x", i+1, caps), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
				defer cancel()
				var out bytes.Buffer
				dev := &xdpPeer{caps: caps}
				var host *Host
				v, err := vm.Start(ctx, vm.Options{
					CPUs: uint32(i + 1), MemoryBytes: 512 << 20,
					KernelPath: filepath.Join(root, prefix+suffix+".elf"),
					InitrdPath: filepath.Join(root, "base.cpio"),
					Cmdline:    "console=hvc0 rdinit=/usr/bin/kwtest -- xdp-net",
					ConsoleOut: &out, BeforeBoot: func(v *vm.VM) { host = NewHost(v, dev) },
				})
				if err != nil {
					t.Fatal(err)
				}
				r, err := v.Wait(ctx)
				v.Close()
				if err != nil || r.Err != nil || r.Code != 0 || !bytes.Contains(out.Bytes(), []byte("XDP host device PASS")) {
					t.Fatalf("%v %+v\n%s", err, r, out.Bytes())
				}
				stats := host.Stats()
				if stats.RxFrames != 8 || stats.RxDropped != 0 || len(dev.sent) != 1 || dev.sent[0][18] != 3 {
					t.Fatalf("stats %+v, TX %x", stats, dev.sent)
				}
			})
		}
	}
}
