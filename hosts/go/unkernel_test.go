// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"unkernel-host/internal/vsock"
)

type safeBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestSyscallMountExports(t *testing.T) {
	root := t.TempDir()
	mounts := []MountConfig{
		{HostPath: root, GuestPath: "/emu"},
		{HostPath: root, GuestPath: "/ro", ReadOnly: true},
		{HostPath: root, GuestPath: "/rx", ReadOnly: true, NativeExec: true},
		{HostPath: root, GuestPath: "/x", NativeExec: true},
	}
	calls, direct, err := prepareSyscalls(&Config{SyscallMounts: mounts}, &temporaryRoot{})
	if err != nil || len(calls.Exports) != len(mounts) || len(direct) != len(mounts) {
		t.Fatalf("prepare mounts: %+v %+v %v", calls, direct, err)
	}
	for i, m := range mounts {
		exp := calls.Exports[i]
		if direct[i] != m || exp.ID != uint64(i+1) || exp.Path != root ||
			exp.ReadOnly != m.ReadOnly || exp.NativeExec != m.NativeExec {
			t.Errorf("mount %+v became %+v, export %+v", m, direct[i], exp)
		}
	}
}

func TestNativeOnlyBootDefaults(t *testing.T) {
	for _, tt := range []struct {
		name               string
		cfg                Config
		root, ro           bool
		cmd, mode, hostNet string
		wantErr            bool
	}{
		{name: "hybrid", cmd: DefaultCmdline, mode: "system"},
		{name: "implicit", root: true, ro: true, cmd: "kwfilefs ro ", mode: "idle"},
		{name: "explicit", root: true, cfg: Config{NativeOnly: true, Init: "/bin/sh", SyscallNetNS: "ns"}, cmd: "kwfilefs rw ", mode: "direct", hostNet: "netns:ns"},
		{name: "override", root: true, cfg: Config{Cmdline: "custom", PID1Mode: "idle", InitArgs: []string{"foo"}, HostNet: "init"}, cmd: "custom", mode: "idle", hostNet: "init"},
		{name: "missing", cfg: Config{NativeOnly: true}, wantErr: true},
		{name: "conflict", root: true, cfg: Config{SyscallNetNS: "ns", HostNet: "init"}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			cfg.InitrdPath, cfg.InitrdBytes, cfg.Distro = "path", []byte("bytes"), "alpine"
			if tt.root {
				cfg.TmpfsBackend = "guest"
				cfg.SyscallMounts = []MountConfig{{HostPath: t.TempDir(), GuestPath: "//./", NativeExec: true, ReadOnly: tt.ro}}
				if !cfg.SyscallMounts[0].IsRoot() {
					t.Fatal("CLI missed root")
				}
			}
			_, _, err := prepareSyscalls(&cfg, &temporaryRoot{})
			if (err != nil) != tt.wantErr {
				t.Fatalf("prepareSyscalls: %v", err)
			}
			if err != nil {
				return
			}
			if cfg.NativeOnly != tt.root || !strings.Contains(cfg.Cmdline, tt.cmd) || cfg.PID1Mode != tt.mode || cfg.HostNet != tt.hostNet {
				t.Fatalf("unexpected boot config %+v", cfg)
			}
			if tt.root {
				if cfg.Stdio != "console" || cfg.InitrdPath != "" || cfg.InitrdBytes != nil || cfg.Distro != "" {
					t.Fatalf("unexpected native options %+v", cfg)
				}
			} else if cfg.InitrdPath != "path" || string(cfg.InitrdBytes) != "bytes" || cfg.Distro != "alpine" {
				t.Fatalf("lost hybrid options %+v", cfg)
			}
		})
	}
}

func TestNativeLibraries(t *testing.T) {
	if filepath.Separator != '/' {
		t.Skip("native-lib uses Linux paths")
	}
	host := t.TempDir()
	libs, err := nativeLibraries([]string{host, "./libs:/opt/vendor/"})
	if err != nil || len(libs) != 2 || libs[0].Target != host || libs[1].Target != "/opt/vendor" || !filepath.IsAbs(libs[1].Host) {
		t.Fatalf("native library paths: %+v %v", libs, err)
	}
	for _, specs := range [][]string{
		{""}, {":/lib"}, {"x:"}, {"x:/"}, {"x:relative"}, {"x:/a/../b"},
		{"x:/lib:/tmp"}, {"x:/$ORIGIN"}, {"x:/lib;/tmp"}, {"x:/a", "y:/a/"},
	} {
		if _, err := nativeLibraries(specs); err == nil {
			t.Errorf("accepted %q", specs)
		}
	}
	for _, cfg := range []Config{
		{NativeLibs: []string{host}},
		{NativeLibs: []string{host}, SyscallMounts: []MountConfig{{HostPath: host, GuestPath: "/", NativeExec: true}}},
	} {
		if _, _, err := prepareSyscalls(&cfg, &temporaryRoot{}); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}

func TestNativeLibraryRemoval(t *testing.T) {
	host := t.TempDir()
	libs, err := nativeLibraries([]string{host + ":/lib/a", host + ":/lib64", "-/lib/", host + ":/lib"})
	if err != nil || len(libs) != 3 || libs[0].Target != "/lib64" ||
		libs[1].Target != "/lib" || libs[1].Host != "" || libs[2].Host != host {
		t.Fatalf("remove and re-add: %+v %v", libs, err)
	}
	libs, err = nativeLibraries([]string{host, "-/usr/lib", "-", host + ":/vendor"})
	if err != nil || len(libs) != 2 || libs[0].Host != "" || libs[0].Target != "/" ||
		libs[1].Target != "/vendor" {
		t.Fatalf("reset: %+v %v", libs, err)
	}
}

func TestHybridExportedRoot(t *testing.T) {
	dir := t.TempDir()
	for _, ro := range []bool{true, false} {
		cfg := Config{Distro: "alpine", InitrdPath: "unused", InitrdBytes: []byte("unused"),
			SyscallMounts: []MountConfig{{HostPath: dir, GuestPath: "/tools", NativeExec: true}, {HostPath: dir, GuestPath: "//./", ReadOnly: ro}}}
		calls, direct, err := prepareSyscalls(&cfg, &temporaryRoot{})
		if err != nil {
			t.Fatal(err)
		}
		if !exportedRoot(direct) || cfg.NativeOnly || cfg.PID1Mode != "idle" || cfg.InitExit != "poweroff" || cfg.InitrdPath != "" || cfg.InitrdBytes != nil || cfg.Distro != "" || cfg.TmpfsBackend != "guest" {
			t.Fatalf("unexpected exported root %+v", cfg)
		}
		if len(calls.Exports) != 2 || calls.Exports[0].ID != 1 || !calls.Exports[0].RootFS || calls.Exports[0].NativeExec || calls.Exports[0].ReadOnly != ro || !calls.Exports[1].NativeExec {
			t.Fatalf("unexpected exports %+v", calls)
		}
		cfg.NativeOnly = true
		if _, _, err = prepareSyscalls(&cfg, &temporaryRoot{}); err == nil {
			t.Fatal("accepted a non-native root with NativeOnly")
		}
	}
}

func TestHybridBootSpec(t *testing.T) {
	for _, network := range []string{"init", "netns:work"} {
		cfg := Config{HostNet: network, InitExit: "poweroff", InitrdBytes: []byte("archive")}
		calls, direct, err := prepareSyscalls(&cfg, &temporaryRoot{})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.NativeOnly || !calls.Network || string(cfg.InitrdBytes) != "archive" ||
			(network != "init" && cfg.SyscallNetNS != "work") {
			t.Fatalf("unexpected config %+v, calls %+v", cfg, calls)
		}
		spec, status := buildBootSpec(cfg, direct, nil, "")
		want := "host_net=" + network + "\x00init_exit=poweroff\x00"
		if network != "init" {
			want = "notify=1\x00" + want + "mode=system\x00stdio=console\x00tty_daemon=0\x00"
		}
		if string(spec) != want || (status == nil) != (network == "init") {
			t.Fatalf("boot spec %q, status %v", spec, status)
		}
	}
}

func TestBootPolicy(t *testing.T) {
	for _, tc := range []struct {
		cfg          Config
		root, notify bool
		exit         string
	}{
		{Config{Cmdline: "rdinit=/custom"}, false, false, "panic"},
		{Config{Hostname: "custom"}, false, true, "panic"},
		{Config{InitArgs: []string{"/bin/sh", ""}}, false, true, "poweroff"},
		{Config{PID1Mode: "idle", InitExit: "panic"}, false, true, "panic"},
		{Config{PID1Mode: "system"}, true, true, "poweroff"},
		{Config{}, true, true, "poweroff"},
	} {
		cfg := tc.cfg
		if tc.root {
			cfg.TmpfsBackend = "guest"
			cfg.SyscallMounts = []MountConfig{{GuestPath: "/", HostPath: t.TempDir(), NativeExec: true}}
		}
		_, mounts, err := prepareSyscalls(&cfg, &temporaryRoot{})
		if err != nil {
			t.Fatal(err)
		}
		spec, status := buildBootSpec(cfg, mounts, nil, "")
		has := func(kv string) bool { return strings.Contains(string(spec), kv+"\x00") }
		if cfg.InitExit != tc.exit || !has("init_exit="+tc.exit) || (status != nil) != tc.notify || has("notify=1") != tc.notify || has("mode="+cfg.PID1Mode) != tc.notify {
			t.Errorf("unexpected policy for %+v: %q", tc, spec)
		}
		if len(cfg.InitArgs) > 0 && !has("argv=/bin/sh\x00argv=") {
			t.Errorf("lost empty argument in %q", spec)
		}
	}
}

func TestPublicSDKSmoke(t *testing.T) {
	defer goleak.VerifyNone(t)

	out := &safeBuf{}
	vm, err := Start(context.Background(), Config{
		Cmdline:    "console=hvc0 rdinit=/init",
		MemoryMiB:  256,
		CPUs:       2,
		ConsoleOut: out,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer vm.Close()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "# ") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "# ") {
		t.Fatalf("never reached prompt; output:\n%s", out.String())
	}

	if err := vm.WriteConsole([]byte("echo SDK_OK; poweroff\n")); err != nil {
		t.Fatalf("WriteConsole: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := vm.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if res.Reason != ExitPoweroff || res.Code != 0 {
		t.Fatalf("Wait got %+v, want ExitPoweroff/0", res)
	}
	if !strings.Contains(out.String(), "SDK_OK") {
		t.Fatalf("missing SDK_OK in output:\n%s", out.String())
	}
}

func TestSyscallMountBootWithoutVsock(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe"), []byte("mounted\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{DLLPath: os.Getenv("UK_P1_DLL"), DisableVsock: true, CPUs: 2, Hostname: "early-boot", SyscallNetNS: "bootnet",
		SyscallMounts: []MountConfig{{HostPath: dir, GuestPath: "/boot dir", ReadOnly: true}}}
	log := &safeBuf{}
	cfg.ConsoleOut = log
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	vm, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	for !strings.Contains(log.String(), "# ") && ctx.Err() == nil {
		time.Sleep(20 * time.Millisecond)
	}
	if err = vm.WriteConsole([]byte("test -e /run/netns/bootnet && hostname && cat '/boot dir/probe'; poweroff\n")); err != nil {
		t.Fatal(err)
	}
	if res, err := vm.Wait(ctx); err != nil || res.Code != 0 || !strings.Contains(log.String(), "early-boot") || !strings.Contains(log.String(), "mounted") {
		t.Fatalf("boot without vsock: %+v %v\n%s", res, err, log.String())
	}

	cfg.Mounts = []MountConfig{{HostPath: dir, GuestPath: "/p9"}}
	if _, err = Start(ctx, cfg); err == nil || !strings.Contains(err.Error(), "9P mounts require vsock") {
		t.Fatalf("9P without vsock: %v", err)
	}
	cfg.Mounts = nil
	cfg.SyscallMounts[0].GuestPath = "/proc"
	vm, err = Start(ctx, cfg)
	if vm != nil {
		vm.Close()
		t.Fatal("mounted over proc")
	}
	var b *BootError
	if !errors.As(err, &b) || b.Stage != "kwfilefs" || b.Path != "/proc" || b.Code != 125 {
		t.Fatalf("configuration failure: %v", err)
	}
}

func TestInitStdioDrainAfterPanic(t *testing.T) {
	s := &stdioServer{done: make(chan struct{}), err: fmt.Errorf("read frame: %w", vsock.ErrClosed)}
	close(s.done)
	if err := s.drain(t.Context(), ExitPanic); err != nil {
		t.Fatal(err)
	}
	if err := s.drain(t.Context(), ExitPoweroff); !errors.Is(err, vsock.ErrClosed) {
		t.Fatalf("lost stream error on normal shutdown: %v", err)
	}
	s.err = errors.New("output writer failed")
	if err := s.drain(t.Context(), ExitPanic); err != s.err {
		t.Fatalf("lost output error on panic: %v", err)
	}
}

func TestInitialStreamsRequireDirectVsock(t *testing.T) {
	for _, cfg := range []Config{
		{Stdio: "unexpected"}, {Stdio: "pipes", PID1Mode: "idle"},
		{Stdio: "pty", PID1Mode: "direct", Init: "/bin/sh", DisableVsock: true},
	} {
		if _, _, err := prepareSyscalls(&cfg, &temporaryRoot{}); err == nil || !strings.Contains(err.Error(), "stdio") && !strings.Contains(err.Error(), "vsock") {
			t.Errorf("config %+v: %v", cfg, err)
		}
	}
}

func TestHybridDirectWithoutVsock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, cpus := range []uint32{1, 2} {
		cfg := Config{CPUs: cpus, DisableVsock: true, Init: "/bin/sh",
			InitArgs: []string{"-ec", "test $$ = 1; exit 38"}, DLLPath: os.Getenv("UK_P1_DLL")}
		vm, err := Start(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		res, err := vm.Wait(ctx)
		vm.Close()
		if err != nil || res.Code != 38 {
			t.Fatalf("direct without vsock: %+v %v", res, err)
		}
		cfg.Init = "/missing"
		if vm, err = Start(ctx, cfg); vm != nil {
			vm.Close()
			t.Fatal("unexpected launch")
		}
		var failure *BootError
		if !errors.As(err, &failure) || failure.Code != 127 || failure.Stage != "exec" || failure.Path != "/missing" {
			t.Fatalf("missing executable: %v", err)
		}
	}
}

func TestTmpfsExecPolicy(t *testing.T) {
	cfg := Config{TmpfsBackend: "guest", TmpfsExec: "noexec", SyscallMounts: []MountConfig{{GuestPath: "/run", Tmpfs: true, TmpfsExec: "auto"}}}
	_, m, err := prepareSyscalls(&cfg, &temporaryRoot{})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := buildBootSpec(cfg, m, nil, "")
	for _, part := range []string{"tmpfs /tmp rw,noexec", "tmpfs /run rw,auto", "tmpfs /dev/shm rw,noexec"} {
		if !strings.Contains(string(spec), part+"\x00") {
			t.Fatalf("missing %q in %q", part, spec)
		}
	}
	for _, cfg := range []Config{
		{TmpfsExec: "emu", SyscallMounts: []MountConfig{{GuestPath: "/", HostPath: t.TempDir(), NativeExec: true}}},
		{SyscallMounts: []MountConfig{{GuestPath: "/m", Tmpfs: true, TmpfsExec: "unknown"}}},
		{SyscallMounts: []MountConfig{{GuestPath: "/m", HostPath: ".", TmpfsExec: "noexec"}}},
	} {
		if _, _, err := prepareSyscalls(&cfg, &temporaryRoot{}); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}

func TestTmpfsBackends(t *testing.T) {
	for _, tc := range []struct {
		native     bool
		name, want string
	}{
		{true, "", "host"}, {false, "auto", "guest"}, {false, "host", "host"}, {true, "guest", "guest"},
	} {
		got, err := tmpfsBackend(tc.name, tc.native)
		if err != nil || got != tc.want {
			t.Errorf("%+v: %q %v", tc, got, err)
		}
	}
	for _, cfg := range []Config{
		{TmpfsBackend: "invalid"}, {TmpfsExec: "scratch"}, {TmpfsBackend: "host", TmpfsExec: "shmem"},
		{SyscallMounts: []MountConfig{{GuestPath: "/m", Tmpfs: true, TmpfsBackend: "bad"}}},
		{SyscallMounts: []MountConfig{{GuestPath: "/m", HostPath: ".", TmpfsBackend: "host"}}},
	} {
		if _, _, err := prepareSyscalls(&cfg, &temporaryRoot{}); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	cfg := Config{TmpfsExec: "shmem", SyscallMounts: []MountConfig{{GuestPath: "/tmp", Tmpfs: true}, {GuestPath: "/dir", HostPath: "."}}}
	calls, m, err := prepareSyscalls(&cfg, &temporaryRoot{})
	if err != nil || len(m) != 2 || m[0].TmpfsBackend != "guest" || len(calls.Exports) != 1 || calls.Exports[0].ID != 2 {
		t.Fatalf("unexpected guest mounts %+v %+v %v", calls, m, err)
	}
}
