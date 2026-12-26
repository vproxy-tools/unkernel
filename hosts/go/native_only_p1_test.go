// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	unkernel "unkernel-host"
)

func TestNativeOnlyP1SDK(t *testing.T) {
	muslRoot := os.Getenv("UK_P1_MUSL_ROOTFS")
	glibcRoot := os.Getenv("UK_P1_GLIBC_ROOTFS")
	kernelPath := os.Getenv("UK_P1_KERNEL")
	dllPath := os.Getenv("UK_P1_DLL")
	if muslRoot == "" || glibcRoot == "" || kernelPath == "" || dllPath == "" {
		t.Skip("set UK_P1_MUSL_ROOTFS, UK_P1_GLIBC_ROOTFS, UK_P1_KERNEL, UK_P1_DLL to run")
	}

	for _, tc := range []struct {
		name   string
		rootfs string
	}{
		{"musl", muslRoot},
		{"glibc", glibcRoot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()

			dynHost := t.TempDir()
			if err := os.WriteFile(filepath.Join(dynHost, "dyn.txt"), []byte("runtime_9p_ok"), 0644); err != nil {
				t.Fatal(err)
			}

			vm, err := unkernel.Start(ctx, unkernel.Config{
				DLLPath:    dllPath,
				KernelPath: kernelPath,
				NativeOnly: true,
				PID1Mode:   "idle",
				Hostname:   "sdk-" + tc.name,
				SyscallMounts: []unkernel.MountConfig{
					{HostPath: tc.rootfs, GuestPath: "/", ReadOnly: true, NativeExec: true},
				},
			})
			if err != nil {
				t.Fatalf("Start(%s): %v", tc.name, err)
			}
			defer vm.Close()

			// 1. vm.Exec on untouched :rx rootfs
			res, err := vm.Exec(ctx, "/bin/sh", []string{"-c", "echo EXEC_OK $(hostname)"})
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("Exec failed: err=%v code=%d out=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
			}
			if got := strings.TrimSpace(string(res.Stdout)); got != "EXEC_OK sdk-"+tc.name {
				t.Fatalf("Exec stdout = %q, want %q", got, "EXEC_OK sdk-"+tc.name)
			}

			// 2. Runtime vm.Mount + vm.Exec + m.Unmount (uses in-memory kwbox 9p / umount)
			m, err := vm.Mount(ctx, unkernel.MountConfig{
				HostPath:  dynHost,
				GuestPath: "/run/dyn9p",
				ReadOnly:  true,
			})
			if err != nil {
				t.Fatalf("Mount failed: %v", err)
			}
			res, err = vm.Exec(ctx, "/bin/sh", []string{"-c", "cat /run/dyn9p/dyn.txt"})
			if err != nil || res.ExitCode != 0 || string(res.Stdout) != "runtime_9p_ok" {
				t.Fatalf("read mounted 9p failed: err=%v code=%d out=%q err=%q", err, res.ExitCode, res.Stdout, res.Stderr)
			}
			if err := m.Unmount(ctx); err != nil {
				t.Fatalf("Unmount failed: %v", err)
			}

			// 3. vm.OpenPTY + Resize (TIOCSWINSZ + SIGWINCH)
			sess, err := vm.OpenPTY(ctx, unkernel.PTYOptions{
				File: "/bin/sh",
				Args: []string{"-c", "trap 'echo GOT_WINCH' WINCH; echo READY; sleep 0.6; stty size"},
				Rows: 24,
				Cols: 80,
			})
			if err != nil {
				t.Fatalf("OpenPTY failed: %v", err)
			}
			var ptyOut bytes.Buffer
			doneRead := make(chan struct{})
			go func() {
				defer close(doneRead)
				buf := make([]byte, 256)
				resized := false
				for {
					n, rerr := sess.Read(buf)
					if n > 0 {
						ptyOut.Write(buf[:n])
						if !resized && strings.Contains(ptyOut.String(), "READY") {
							resized = true
							_ = sess.Resize(40, 120)
						}
					}
					if rerr != nil {
						return
					}
				}
			}()
			st, err := sess.Wait(ctx)
			_ = sess.Close()
			<-doneRead
			if err != nil || st.ExitCode != 0 {
				t.Fatalf("PTY failed: err=%v st=%+v out=%q", err, st, ptyOut.String())
			}
			if !strings.Contains(ptyOut.String(), "40 120") {
				t.Fatalf("PTY TIOCSWINSZ not reflected in stty size: out=%q", ptyOut.String())
			}

			// 4. vm.Shutdown (uses in-memory kwbox shutdown)
			exitRes, err := vm.Shutdown(ctx)
			if err != nil {
				t.Fatalf("Shutdown failed: %v", err)
			}
			if exitRes.Reason != unkernel.ExitPoweroff || exitRes.Code != 0 {
				t.Fatalf("Shutdown ExitResult = %+v, want ExitPoweroff code=0", exitRes)
			}
		})
	}
}

func TestNativeOnlyP1ScratchIdleShutdown(t *testing.T) {
	kernelPath := os.Getenv("UK_P1_KERNEL")
	dllPath := os.Getenv("UK_P1_DLL")
	if kernelPath == "" || dllPath == "" {
		t.Skip("set UK_P1_KERNEL, UK_P1_DLL to run")
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0755); err != nil {
		t.Fatal(err)
	}
	// Completely empty rootfs (zero binaries on disk, not even /bin/sh!).
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var con bytes.Buffer
	vm, err := unkernel.Start(ctx, unkernel.Config{
		DLLPath:    dllPath,
		KernelPath: kernelPath,
		NativeOnly: true,
		PID1Mode:   "idle",
		ConsoleOut: io.Writer(&con),
		SyscallMounts: []unkernel.MountConfig{
			{HostPath: root, GuestPath: "/", ReadOnly: true, NativeExec: true},
		},
	})
	if err != nil {
		t.Fatalf("Start(scratch idle): %v", err)
	}
	defer vm.Close()

	// Shut down completely empty scratch VM via in-memory kwbox shutdown over vsock!
	exitRes, err := vm.Shutdown(ctx)
	if err != nil {
		t.Fatalf("Shutdown(scratch): %v (console: %s)", err, con.String())
	}
	if exitRes.Reason != unkernel.ExitPoweroff || exitRes.Code != 0 {
		t.Fatalf("Shutdown(scratch) ExitResult = %+v, want ExitPoweroff code=0", exitRes)
	}
}
