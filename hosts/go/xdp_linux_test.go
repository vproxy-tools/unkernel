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

	"unkernel-host/internal/testnet"
)

func TestNativeXDP(t *testing.T) {
	root, build := os.Getenv("UK_XDP_ROOT"), os.Getenv("UK_XDP_BUILD")
	if root == "" || build == "" {
		t.Skip("run native/tests/native-proxy/ebpf.sh")
	}
	images := []string{"vmlinux"}
	if runtime.GOARCH == "amd64" {
		images = append(images, "vmlinux-hybrid")
	}
	for _, image := range images {
		for i, suffix := range []string{"", "-smp"} {
			for _, mode := range []string{"interp", "jit"} {
				t.Run(fmt.Sprintf("%s%s-%s", image, suffix, mode), func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
					defer cancel()
					dev := &testnet.XDPPeer{}
					var out, errout, console bytes.Buffer
					v, err := Start(ctx, Config{
						DLLPath:    os.Getenv("UNKERNEL_SO"),
						KernelPath: filepath.Join(build, image+suffix+".elf"),
						CPUs:       uint32(i + 1), MemoryMiB: 512, AllowBPFJIT: mode == "jit",
						SyscallMounts: []MountConfig{{HostPath: root, GuestPath: "/", NativeExec: true, ReadOnly: true}},
						NetDevice:     dev, Init: "/ebpf", InitArgs: []string{mode, "xdp"},
						NoTTYDaemon: true, Stdio: "pipes", Stdout: &out, Stderr: &errout, ConsoleOut: &console,
					})
					if err != nil {
						t.Fatal(err)
					}
					r, err := v.Wait(ctx)
					stats := v.NetStats()
					v.Close()
					if err != nil || r.Err != nil || r.Code != 0 || !bytes.Contains(out.Bytes(), []byte("PASS native XDP chain")) {
						t.Fatalf("%v %+v\n%s\n%s\n%s", err, r, out.Bytes(), errout.Bytes(), console.Bytes())
					}
					if stats.RxFrames != 13 || stats.RxDropped != 0 || len(dev.Sent) != 1 || dev.Sent[0][18] != 7 {
						t.Fatalf("stats %+v, TX %x", stats, dev.Sent)
					}
					t.Log(out.String())
				})
			}
		}
	}
}
