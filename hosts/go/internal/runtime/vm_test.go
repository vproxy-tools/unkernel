// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package runtime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"unkernel-host/internal/abi"
)

func TestHugePageFlag(t *testing.T) {
	for mode, want := range map[string]uint32{
		"": 0, "off": 0, "thp": abi.CfgFlagTHP,
		"2M": abi.CfgFlagHuge2M, "512m": abi.CfgFlagHuge512M, "1G": abi.CfgFlagHuge1G,
	} {
		if got, err := hugePageFlag(mode); err != nil || got != want {
			t.Errorf("hugePageFlag(%q) = %#x, %v, want %#x", mode, got, err, want)
		}
	}
	for _, mode := range []string{"0", "512K", "2M,1G", "auto"} {
		if _, err := hugePageFlag(mode); err == nil {
			t.Errorf("accepted invalid hugepages %q", mode)
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "native", "build", KernelName(1, false))); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate hybrid kernel above %s", wd)
		}
		dir = parent
	}
}

type consoleCollector struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
}

func newConsoleCollector() *consoleCollector {
	return &consoleCollector{notify: make(chan struct{}, 1)}
}

func (c *consoleCollector) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(p)
	c.mu.Unlock()
	select {
	case c.notify <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (c *consoleCollector) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *consoleCollector) WaitFor(t *testing.T, re *regexp.Regexp, timeout time.Duration) string {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		s := c.String()
		if re.MatchString(s) {
			return s
		}
		select {
		case <-c.notify:
		case <-deadline.C:
			tail := s
			if len(tail) > 1200 {
				tail = tail[len(tail)-1200:]
			}
			t.Fatalf("timed out after %v waiting for %q; console tail:\n%s", timeout, re.String(), tail)
		}
	}
}

func TestG0_UPBootConsolePoweroff(t *testing.T) {
	defer func() {
		if err := goleak.Find(); err != nil {
			dumpGoroutines(t)
			t.Fatalf("goroutine leak: %v", err)
		}
	}()

	root := repoRoot(t)
	con := newConsoleCollector()

	vm, err := Start(context.Background(), Options{
		KernelPath:     filepath.Join(root, "native", "build", KernelName(1, false)),
		InitrdPath:     filepath.Join(root, "native", "build", "base.cpio"),
		Cmdline:        "console=hvc0 rdinit=/init",
		MemoryBytes:    256 * 1024 * 1024,
		CPUs:           1,
		ForceHighArena: true,
		ConsoleOut:     con,
		ConsoleRows:    24,
		ConsoleCols:    80,
	})
	if err != nil {
		t.Fatalf("Start UP VM: %v", err)
	}
	defer vm.Close()

	if uint64(vm.ArenaBase()) <= 4*1024*1024*1024 {
		t.Fatalf("expected ArenaBase > 4 GiB, got %#x", vm.ArenaBase())
	}

	con.WaitFor(t, regexp.MustCompile(`# `), 15*time.Second)

	if err := vm.WriteConsole([]byte("uname -a; stty size; echo G0_UP_OK\n")); err != nil {
		t.Fatalf("WriteConsole: %v", err)
	}
	con.WaitFor(t, regexp.MustCompile(`aarch64.*Linux[\s\S]*24 80[\s\S]*G0_UP_OK`), 10*time.Second)

	vm.ResizeConsole(40, 120)
	if err := vm.WriteConsole([]byte("stty size; poweroff\n")); err != nil {
		t.Fatalf("WriteConsole poweroff: %v", err)
	}
	con.WaitFor(t, regexp.MustCompile(`40 120`), 10*time.Second)

	waitCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := vm.Wait(waitCtx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if res.Reason != ExitPoweroff || res.Code != 0 {
		t.Fatalf("got ExitResult=%+v, want ExitPoweroff/0", res)
	}
	if banner := vm.LinuxBanner(); !strings.Contains(banner, "Linux version") {
		t.Fatalf("unexpected LinuxBanner: %q", banner)
	}

	// Idempotent Close
	if err := vm.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := vm.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestG0_SMP4BootConsolePoweroff(t *testing.T) {
	defer func() {
		if err := goleak.Find(); err != nil {
			dumpGoroutines(t)
			t.Fatalf("goroutine leak: %v", err)
		}
	}()

	root := repoRoot(t)
	con := newConsoleCollector()

	vm, err := Start(context.Background(), Options{
		KernelPath:     filepath.Join(root, "native", "build", KernelName(2, false)),
		InitrdPath:     filepath.Join(root, "native", "build", "base.cpio"),
		Cmdline:        "console=hvc0 rdinit=/init",
		MemoryBytes:    256 * 1024 * 1024,
		CPUs:           4,
		ForceHighArena: true,
		ConsoleOut:     con,
	})
	if err != nil {
		t.Fatalf("Start SMP-4 VM: %v", err)
	}
	defer vm.Close()

	con.WaitFor(t, regexp.MustCompile(`# `), 15*time.Second)
	if err := vm.WriteConsole([]byte("cat /sys/devices/system/cpu/online; echo SMP4_OK; poweroff\n")); err != nil {
		t.Fatalf("WriteConsole: %v", err)
	}
	con.WaitFor(t, regexp.MustCompile(`0-3[\s\S]*SMP4_OK`), 10*time.Second)

	waitCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := vm.Wait(waitCtx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if res.Reason != ExitPoweroff || res.Code != 0 {
		t.Fatalf("SMP-4 got ExitResult=%+v, want ExitPoweroff/0", res)
	}
	_ = vm.Close()
}

func TestG0_ExitReasons(t *testing.T) {
	defer func() {
		if err := goleak.Find(); err != nil {
			dumpGoroutines(t)
			t.Fatalf("goroutine leak: %v", err)
		}
	}()

	root := repoRoot(t)
	upKernel := filepath.Join(root, "native", "build", KernelName(1, false))
	smpKernel := filepath.Join(root, "native", "build", KernelName(2, false))
	initrd := filepath.Join(root, "native", "build", "base.cpio")

	t.Run("reboot", func(t *testing.T) {
		con := newConsoleCollector()
		vm, err := Start(context.Background(), Options{
			KernelPath:  upKernel,
			InitrdPath:  initrd,
			Cmdline:     "console=hvc0 rdinit=/init",
			MemoryBytes: 256 * 1024 * 1024,
			ConsoleOut:  con,
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()
		con.WaitFor(t, regexp.MustCompile(`# `), 15*time.Second)
		_ = vm.WriteConsole([]byte("reboot\n"))
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, err := vm.Wait(ctx)
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if res.Reason != ExitReboot || res.Code != 2 {
			t.Fatalf("reboot got %+v, want ExitReboot/2", res)
		}
	})

	t.Run("panic_up", func(t *testing.T) {
		vm, err := Start(context.Background(), Options{
			KernelPath:  upKernel,
			InitrdPath:  initrd,
			Cmdline:     "console=hvc0 rdinit=/bin/true",
			MemoryBytes: 256 * 1024 * 1024,
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, err := vm.Wait(ctx)
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if res.Reason != ExitPanic || res.Code != 253 {
			t.Fatalf("panic UP got %+v, want ExitPanic/253", res)
		}
	})

	t.Run("panic_smp4", func(t *testing.T) {
		// Repeat several times to stress sec_halt_state atomic CAS vs stop_requested race.
		for i := 0; i < 4; i++ {
			vm, err := Start(context.Background(), Options{
				KernelPath:  smpKernel,
				InitrdPath:  initrd,
				Cmdline:     "console=hvc0 rdinit=/bin/true",
				MemoryBytes: 256 * 1024 * 1024,
				CPUs:        4,
			})
			if err != nil {
				t.Fatalf("iter %d Start: %v", i, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			res, err := vm.Wait(ctx)
			cancel()
			_ = vm.Close()
			if err != nil {
				t.Fatalf("iter %d Wait: %v", i, err)
			}
			if res.Reason != ExitPanic || res.Code != 253 {
				t.Fatalf("iter %d panic SMP4 got %+v, want ExitPanic/253", i, res)
			}
		}
	})

	t.Run("caller_close", func(t *testing.T) {
		con := newConsoleCollector()
		vm, err := Start(context.Background(), Options{
			KernelPath:  upKernel,
			InitrdPath:  initrd,
			Cmdline:     "console=hvc0 rdinit=/init",
			MemoryBytes: 256 * 1024 * 1024,
			ConsoleOut:  con,
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		con.WaitFor(t, regexp.MustCompile(`# `), 15*time.Second)
		// Concurrent idempotent Close() calls
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = vm.Close()
			}()
		}
		wg.Wait()
		res, err := vm.Wait(context.Background())
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if res.Reason != ExitStopped || res.Code != 0 {
			t.Fatalf("caller Close got %+v, want ExitStopped/0", res)
		}
	})

	t.Run("context_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		con := newConsoleCollector()
		vm, err := Start(ctx, Options{
			KernelPath:  upKernel,
			InitrdPath:  initrd,
			Cmdline:     "console=hvc0 rdinit=/init",
			MemoryBytes: 256 * 1024 * 1024,
			ConsoleOut:  con,
		})
		if err != nil {
			cancel()
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()
		con.WaitFor(t, regexp.MustCompile(`# `), 15*time.Second)
		cancel()
		waitCtx, wCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer wCancel()
		res, err := vm.Wait(waitCtx)
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if res.Reason != ExitStopped || res.Code != 0 {
			t.Fatalf("context cancel got %+v, want ExitStopped/0", res)
		}
	})
}

func TestG0_CallbackPanicAndReentrancy(t *testing.T) {
	defer func() {
		if err := goleak.Find(); err != nil {
			dumpGoroutines(t)
			t.Fatalf("goroutine leak: %v", err)
		}
	}()

	root := repoRoot(t)
	upKernel := filepath.Join(root, "native", "build", KernelName(1, false))
	initrd := filepath.Join(root, "native", "build", "base.cpio")

	t.Run("panic_recovered_not_crossing_ffi", func(t *testing.T) {
		var fired atomic.Bool
		vm, err := Start(context.Background(), Options{
			KernelPath:  upKernel,
			InitrdPath:  initrd,
			Cmdline:     "console=hvc0 rdinit=/init",
			MemoryBytes: 256 * 1024 * 1024,
			OnConsoleOutput: func(b []byte) {
				if fired.CompareAndSwap(false, true) {
					panic("injected callback boom")
				}
			},
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, err := vm.Wait(ctx)
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if res.Reason != ExitError || res.Err == nil || !strings.Contains(res.Err.Error(), "injected callback boom") {
			t.Fatalf("expected ExitError with injected callback boom, got %+v", res)
		}
	})

	t.Run("reentrant_resume_and_close_blocked", func(t *testing.T) {
		var vmPtr atomic.Pointer[VM]
		var tested atomic.Bool
		var busyKind atomic.Uint32
		var closeErr atomic.Value

		vm, err := Start(context.Background(), Options{
			KernelPath:  upKernel,
			InitrdPath:  initrd,
			Cmdline:     "console=hvc0 rdinit=/init",
			MemoryBytes: 256 * 1024 * 1024,
			OnConsoleOutput: func(b []byte) {
				v := vmPtr.Load()
				if v == nil || !tested.CompareAndSwap(false, true) {
					return
				}
				ex := v.ResumeOnceForTest()
				busyKind.Store(ex.Kind)
				if err := v.Close(); err != nil {
					closeErr.Store(err)
				}
			},
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		vmPtr.Store(vm)
		defer vm.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, err = vm.Wait(ctx)
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if !tested.Load() {
			t.Fatal("callback did not fire")
		}
		if abi.ExitKind(busyKind.Load()) != abi.ExitBusy {
			t.Fatalf("reentrant ResumeOnceForTest kind = %d, want UK_EXIT_BUSY (%d)", busyKind.Load(), abi.ExitBusy)
		}
		gotErr, _ := closeErr.Load().(error)
		if !errors.Is(gotErr, ErrReentrantClose) {
			t.Fatalf("reentrant Close err = %v, want ErrReentrantClose", gotErr)
		}
	})
}

func TestG0_Concurrent4VMsAndAggressiveGC(t *testing.T) {
	defer func() {
		if err := goleak.Find(); err != nil {
			dumpGoroutines(t)
			t.Fatalf("goroutine leak: %v", err)
		}
	}()

	root := repoRoot(t)
	upKernel := filepath.Join(root, "native", "build", KernelName(1, false))
	smpKernel := filepath.Join(root, "native", "build", KernelName(2, false))
	initrd := filepath.Join(root, "native", "build", "base.cpio")

	gcStop := make(chan struct{})
	gcDone := make(chan struct{})
	go func() {
		defer close(gcDone)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-gcStop:
				return
			case <-ticker.C:
				goruntime.GC()
			}
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			con := newConsoleCollector()
			kPath := upKernel
			cpus := uint32(1)
			if idx%2 == 1 {
				kPath = smpKernel
				cpus = 2
			}
			vm, err := Start(context.Background(), Options{
				KernelPath:     kPath,
				InitrdPath:     initrd,
				Cmdline:        "console=hvc0 rdinit=/init",
				MemoryBytes:    256 * 1024 * 1024,
				CPUs:           cpus,
				ForceHighArena: true,
				ConsoleOut:     con,
			})
			if err != nil {
				errCh <- err
				return
			}
			defer vm.Close()
			con.WaitFor(t, regexp.MustCompile(`# `), 25*time.Second)
			_ = vm.WriteConsole([]byte("echo CONC_OK; poweroff\n"))
			con.WaitFor(t, regexp.MustCompile(`CONC_OK`), 15*time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			res, err := vm.Wait(ctx)
			cancel()
			if err != nil {
				errCh <- err
				return
			}
			if res.Reason != ExitPoweroff || res.Code != 0 {
				errCh <- errors.New("unexpected exit: " + res.Reason.String())
			}
		}(i)
	}

	wg.Wait()
	close(gcStop)
	<-gcDone
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent VM failed: %v", err)
	}
}

func TestG0_Lifecycle20RoundsZeroLeak(t *testing.T) {
	root := repoRoot(t)
	upKernel := filepath.Join(root, "native", "build", KernelName(1, false))
	smpKernel := filepath.Join(root, "native", "build", KernelName(2, false))
	initrd := filepath.Join(root, "native", "build", "base.cpio")

	runRound := func(round int, usePoweroff bool, useSMP bool) {
		con := newConsoleCollector()
		kPath := upKernel
		cpus := uint32(1)
		if useSMP {
			kPath = smpKernel
			cpus = 2
		}
		vm, err := Start(context.Background(), Options{
			KernelPath:  kPath,
			InitrdPath:  initrd,
			Cmdline:     "console=hvc0 rdinit=/init",
			MemoryBytes: 128 * 1024 * 1024,
			CPUs:        cpus,
			ConsoleOut:  con,
		})
		if err != nil {
			t.Fatalf("round %d Start: %v", round, err)
		}
		con.WaitFor(t, regexp.MustCompile(`# `), 15*time.Second)
		if usePoweroff {
			_ = vm.WriteConsole([]byte("poweroff\n"))
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			res, err := vm.Wait(ctx)
			cancel()
			if err != nil {
				_ = vm.Close()
				t.Fatalf("round %d Wait: %v", round, err)
			}
			if res.Reason != ExitPoweroff {
				_ = vm.Close()
				t.Fatalf("round %d expected poweroff, got %+v", round, res)
			}
		}
		if err := vm.Close(); err != nil {
			t.Fatalf("round %d Close: %v", round, err)
		}
	}

	// 2 warmup rounds
	runRound(-2, true, false)
	runRound(-1, false, true)
	goruntime.GC()
	debug.FreeOSMemory()
	time.Sleep(50 * time.Millisecond)

	before := sampleProcessMetrics(t)

	// 20 measured rounds (alternating poweroff/stop and UP/SMP)
	for i := 0; i < 20; i++ {
		runRound(i, i%2 == 0, i%4 == 3)
	}

	goruntime.GC()
	debug.FreeOSMemory()
	time.Sleep(100 * time.Millisecond)

	after := sampleProcessMetrics(t)

	handleDelta := int64(after.Handles) - int64(before.Handles)
	threadDelta := after.Threads - before.Threads
	memDeltaMiB := after.PrivateMiB - before.PrivateMiB

	t.Logf("20-round lifecycle metrics: handles %d->%d (delta=%d), threads %d->%d (delta=%d), privateMiB %.2f->%.2f (delta=%.2f MiB)",
		before.Handles, after.Handles, handleDelta,
		before.Threads, after.Threads, threadDelta,
		before.PrivateMiB, after.PrivateMiB, memDeltaMiB)

	if err := goleak.Find(); err != nil {
		dumpGoroutines(t)
		t.Fatalf("goroutine leak after 20 rounds: %v", err)
	}
	if handleDelta > 16 {
		t.Fatalf("Win32 handle leak detected: delta=%d (before=%d after=%d)", handleDelta, before.Handles, after.Handles)
	}
	if threadDelta > 4 {
		t.Fatalf("Win32 thread leak detected: delta=%d (before=%d after=%d)", threadDelta, before.Threads, after.Threads)
	}
	if memDeltaMiB > 48 {
		t.Fatalf("Private memory leak detected: delta=%.2f MiB (before=%.2f after=%.2f)", memDeltaMiB, before.PrivateMiB, after.PrivateMiB)
	}
}
