// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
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
	calls, direct, hasRootFS, rootRO, err := prepareSyscalls(Config{SyscallMounts: mounts})
	if err != nil || hasRootFS || rootRO || len(calls.Exports) != len(mounts) || len(direct) != len(mounts) {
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
