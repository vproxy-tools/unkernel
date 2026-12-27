// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel_test

import (
	"bytes"
	"context"
	"errors"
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

func TestSyscallMountBootControls(t *testing.T) {
	root := os.Getenv("UK_P1_MUSL_ROOTFS")
	if root == "" {
		t.Skip("set UK_P1_MUSL_ROOTFS to run both boot paths")
	}
	for _, mode := range []string{"hybrid", "native"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "probe"), []byte("shared"), 0644); err != nil {
				t.Fatal(err)
			}
			cfg := unkernel.Config{
				DLLPath:  os.Getenv("UK_P1_DLL"),
				Hostname: "kwboot-test", Env: []string{"BOOT=default", "REPLACE=original"},
				Mounts:        []unkernel.MountConfig{{HostPath: dir, GuestPath: "/p9 dir", ReadOnly: true}},
				SyscallMounts: []unkernel.MountConfig{{HostPath: dir, GuestPath: "/sc dir", ReadOnly: true}},
			}
			if mode == "native" {
				cfg.SyscallMounts = append(cfg.SyscallMounts, unkernel.MountConfig{HostPath: root, GuestPath: "/", ReadOnly: true, NativeExec: true})
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			vm, err := unkernel.Start(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer vm.Close()
			res, err := vm.Exec(ctx, "/bin/sh", []string{"-ec", `test "$(hostname)" = kwboot-test
test "$BOOT:$REPLACE" = default:extra
test "$(id -u):$(id -g)" = 32123:32124`}, unkernel.ExecOptions{User: "32123:32124", Env: map[string]string{"REPLACE": "extra"}})
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("user or environment: %+v %v", res, err)
			}
			res, err = vm.Exec(ctx, "/bin/sh", []string{"-ec", `test "$REPLACE" = original
test "$(cat '/p9 dir/probe')" = shared
test "$(cat '/sc dir/probe')" = shared`}, unkernel.ExecOptions{User: "root"})
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("configured mounts: %+v %v", res, err)
			}
			if mode == "native" {
				tools := t.TempDir()
				if err := os.WriteFile(filepath.Join(tools, "kwbox"), []byte("#!/bin/sh\necho image-kwbox\n"), 0755); err != nil {
					t.Fatal(err)
				}
				shadow, err := vm.Mount(ctx, unkernel.MountConfig{HostPath: tools, GuestPath: "/usr/bin", ReadOnly: true})
				if err != nil {
					t.Fatal(err)
				}
				res, err := vm.Exec(ctx, "/usr/bin/kwbox", nil, unkernel.ExecOptions{User: "root"})
				if err != nil || res.ExitCode != 0 || string(res.Stdout) != "image-kwbox\n" {
					t.Fatalf("guest kwbox: %+v %v", res, err)
				}
				if err = shadow.Unmount(ctx); err != nil {
					t.Fatal(err)
				}
			}
			m, err := vm.Mount(ctx, unkernel.MountConfig{HostPath: dir, GuestPath: "/runtime", ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			if err = m.Unmount(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err = vm.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeOnlyBootStatus(t *testing.T) {
	root := os.Getenv("UK_P1_MUSL_ROOTFS")
	if root == "" {
		t.Skip("needs the native rootfs fixture")
	}
	for _, cores := range []uint32{1, 2} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cfg := unkernel.Config{CPUs: cores, DLLPath: os.Getenv("UK_P1_DLL"), DisableVsock: true,
			SyscallMounts: []unkernel.MountConfig{{HostPath: root, GuestPath: "/", ReadOnly: true, NativeExec: true}},
			Init:          "/bin/sh", InitArgs: []string{"-c", "exit 37"}}
		vm, err := unkernel.Start(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		res, err := vm.Wait(ctx)
		vm.Close()
		if err != nil || res.Code != 37 {
			t.Fatalf("fast exit cpus=%d: %+v %v", cores, res, err)
		}
		for _, c := range []struct {
			stage, path string
			code        int
		}{
			{"exec", "/missing-init", 127}, {"chdir", "/missing workdir", 126}, {"user", "missing-user", 126},
		} {
			failed := cfg
			switch c.stage {
			case "exec":
				failed.Init = c.path
			case "chdir":
				failed.Workdir = c.path
			case "user":
				failed.User = c.path
			}
			vm, err := unkernel.Start(ctx, failed)
			if vm != nil {
				vm.Close()
				t.Fatalf("unexpected successful boot for %s", c.stage)
			}
			var failure *unkernel.BootError
			if !errors.As(err, &failure) || failure.Code != c.code || failure.Stage != c.stage || failure.Path != c.path || failure.Errno <= 0 {
				t.Fatalf("cpus=%d expected %+v, got %v", cores, c, err)
			}
		}
	}
}

func TestNativeOnlyInitialStreams(t *testing.T) {
	root := os.Getenv("UK_P1_MUSL_ROOTFS")
	if root == "" {
		t.Skip("needs the native rootfs fixture")
	}
	for _, cpus := range []uint32{1, 2} {
		for _, mode := range []string{"pipes", "pty"} {
			want := bytes.Repeat([]byte("stream-data\n"), 32768)
			command := "test $$ = 1; test -p /dev/stdin; test -p /dev/stdout; test -p /dev/stderr; cat; printf tail; printf error >&2; exit 41"
			if mode == "pty" {
				command = "test $$ = 1; test -t 0; test -t 1; test -t 2; stty size; read line; echo reply-$line >&2; exit 41"
				want = []byte("hello\n")
			}
			var out, errOut bytes.Buffer
			cfg := unkernel.Config{DLLPath: os.Getenv("UK_P1_DLL"), CPUs: cpus, Stdio: mode, NoTTYDaemon: true, ConsoleRows: 33, ConsoleCols: 91,
				Stdin: bytes.NewReader(want), Stdout: &out, Stderr: &errOut,
				Init: "/bin/sh", InitArgs: []string{"-ec", command},
				SyscallMounts: []unkernel.MountConfig{{HostPath: root, GuestPath: "/", ReadOnly: true, NativeExec: true}}}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			vm, err := unkernel.Start(ctx, cfg)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			res, err := vm.Wait(ctx)
			vm.Close()
			cancel()
			if err != nil || res.Code != 41 {
				t.Fatalf("cpus=%d mode=%s result=%+v err=%v stderr=%q", cpus, mode, res, err, errOut.String())
			}
			if mode == "pipes" {
				if !bytes.Equal(out.Bytes(), append(want, []byte("tail")...)) || errOut.String() != "error" {
					t.Fatalf("pipe bytes=%d stderr=%q", out.Len(), errOut.String())
				}
			} else if !strings.Contains(out.String(), "33 91") || !strings.Contains(out.String(), "reply-hello") || errOut.Len() != 0 {
				t.Fatalf("pty stdout=%q stderr=%q", out.String(), errOut.String())
			}
		}
	}
}

func TestNativeOnlySystemInit(t *testing.T) {
	testExportedSystemInit(t, os.Getenv("UK_P1_MUSL_ROOTFS"), true)
}

func TestSyscallMountHybridSystemInit(t *testing.T) {
	testExportedSystemInit(t, os.Getenv("UK_P14_ROOTFS"), false)
}

func testExportedSystemInit(t *testing.T, src string, native bool) {
	t.Helper()
	if src == "" {
		t.Skip("needs Linux Alpine rootfs")
	}
	// Launch the distro's actual /sbin/init with a minimal sysinit job
	// to verify which process owns PID 1 and that init can power off.
	root := t.TempDir()
	for _, dir := range []string{"sbin", "bin", "lib", "etc", "tmp", "dev", "sys", "proc", "run"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	libs, err := filepath.Glob(filepath.Join(src, "lib/ld-musl-*.so.1"))
	if err != nil || len(libs) != 1 {
		t.Fatal(libs, err)
	}
	for _, path := range []string{"bin/busybox", "lib/" + filepath.Base(libs[0])} {
		data, err := os.ReadFile(filepath.Join(src, path))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(root, path), data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"sbin/init", "bin/sh"} {
		if err := os.Symlink("/bin/busybox", filepath.Join(root, file)); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(filepath.Join(root, "etc/inittab"), []byte("::sysinit:/bin/sh /etc/check\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "etc/check"), []byte("echo $PPID >/pid; /bin/busybox poweroff -f\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, cores := range []uint32{1, 2} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		vm, err := unkernel.Start(ctx, unkernel.Config{CPUs: cores, PID1Mode: "system", DLLPath: os.Getenv("UK_P1_DLL"), DisableVsock: true,
			SyscallMounts: []unkernel.MountConfig{{HostPath: root, GuestPath: "/", NativeExec: native}}})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		res, err := vm.Wait(ctx)
		vm.Close()
		cancel()
		if err != nil || res.Code != 0 {
			t.Fatalf("system init: %+v %v", res, err)
		}
		if pid, err := os.ReadFile(filepath.Join(root, "pid")); err != nil || string(pid) != "1\n" {
			t.Fatalf("init PID: %q %v", pid, err)
		}
		if err = os.Remove(filepath.Join(root, "pid")); err != nil {
			t.Fatal(err)
		}
	}
}
