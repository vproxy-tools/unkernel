// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"unkernel-host/internal/kwtty"
)

type syncCollector struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
}

func newSyncCollector() *syncCollector {
	return &syncCollector{notify: make(chan struct{}, 1)}
}

func (c *syncCollector) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(p)
	c.mu.Unlock()
	select {
	case c.notify <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (c *syncCollector) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *syncCollector) WaitFor(t *testing.T, re *regexp.Regexp, timeout time.Duration) string {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		s := c.String()
		if re.MatchString(s) {
			return s
		}
		select {
		case <-c.notify:
		case <-timer.C:
			tail := s
			if len(tail) > 1200 {
				tail = tail[len(tail)-1200:]
			}
			t.Fatalf("timed out waiting for %q; tail:\n%s", re.String(), tail)
		}
	}
}

func TestG1_AlpineDataDiskPersistenceAndShutdown(t *testing.T) {
	defer goleak.VerifyNone(t)

	dir := t.TempDir()
	dataImg := filepath.Join(dir, "kwdata.img")

	// Boot #1: create data disk from template, write both /data and overlay root, sync, graceful Shutdown.
	{
		vm, err := Start(context.Background(), Config{
			Distro:         "alpine",
			DataDisk:       dataImg,
			MemoryMiB:      512,
			ForceHighArena: true,
		})
		if err != nil {
			t.Fatalf("Boot #1 Start: %v", err)
		}
		defer vm.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		res, err := vm.Exec(ctx, "sh", []string{"-c",
			"echo G1_DATA_PERSIST > /data/g1.txt && echo G1_ROOT_PERSIST > /etc/g1_root.txt && sync && cat /data/g1.txt /etc/g1_root.txt",
		}, ExecOptions{User: "root"})
		if err != nil {
			t.Fatalf("Boot #1 Exec: %v (stderr=%s)", err, string(res.Stderr))
		}
		if res.ExitCode != 0 {
			t.Fatalf("Boot #1 Exec exit=%d stderr=%s", res.ExitCode, string(res.Stderr))
		}
		out := string(res.Stdout)
		if !strings.Contains(out, "G1_DATA_PERSIST") || !strings.Contains(out, "G1_ROOT_PERSIST") {
			t.Fatalf("unexpected Boot #1 stdout: %q", out)
		}

		st := vm.BlockStats()
		if st.Writes == 0 || st.Flushes == 0 {
			t.Fatalf("expected non-zero writes and flushes, got %+v", st)
		}

		shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancelShut()
		exitRes, err := vm.Shutdown(shutCtx)
		if err != nil {
			t.Fatalf("Boot #1 Shutdown: %v", err)
		}
		if exitRes.Reason != ExitPoweroff || exitRes.Code != 0 {
			t.Fatalf("Boot #1 Shutdown got %+v, want ExitPoweroff/0", exitRes)
		}
		if err := vm.Close(); err != nil {
			t.Fatalf("Boot #1 Close: %v", err)
		}
	}

	// Boot #2: verify data and overlay root persisted across reboot.
	{
		vm, err := Start(context.Background(), Config{
			Distro:    "alpine",
			DataDisk:  dataImg,
			MemoryMiB: 512,
		})
		if err != nil {
			t.Fatalf("Boot #2 Start: %v", err)
		}
		defer vm.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		res, err := vm.Exec(ctx, "sh", []string{"-c", "cat /data/g1.txt; cat /etc/g1_root.txt"}, ExecOptions{User: "root"})
		if err != nil {
			t.Fatalf("Boot #2 Exec: %v", err)
		}
		if res.ExitCode != 0 {
			t.Fatalf("Boot #2 Exec exit=%d stderr=%s", res.ExitCode, string(res.Stderr))
		}
		out := string(res.Stdout)
		if !strings.Contains(out, "G1_DATA_PERSIST") || !strings.Contains(out, "G1_ROOT_PERSIST") {
			t.Fatalf("persistence failed across reboot; stdout=%q", out)
		}

		shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancelShut()
		exitRes, err := vm.Shutdown(shutCtx)
		if err != nil {
			t.Fatalf("Boot #2 Shutdown: %v", err)
		}
		if exitRes.Reason != ExitPoweroff || exitRes.Code != 0 {
			t.Fatalf("Boot #2 Shutdown got %+v, want ExitPoweroff/0", exitRes)
		}
		_ = vm.Close()
	}
}

func TestG1_DebianBootAndExec(t *testing.T) {
	defer goleak.VerifyNone(t)

	if _, err := findArtifact(filepath.Join("vendor", "build", "distro", "debian.erofs")); err != nil {
		t.Skip("debian.erofs not present")
	}

	vm, err := Start(context.Background(), Config{
		Distro:    "debian",
		MemoryMiB: 512,
	})
	if err != nil {
		t.Fatalf("Start Debian: %v", err)
	}
	defer vm.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := vm.Exec(ctx, "sh", []string{"-c", "getconf GNU_LIBC_VERSION && apt --version && head -n 2 /etc/os-release"})
	if err != nil {
		t.Fatalf("Debian Exec: %v (stderr=%s)", err, string(res.Stderr))
	}
	if res.ExitCode != 0 {
		t.Fatalf("Debian Exec exit=%d stderr=%s", res.ExitCode, string(res.Stderr))
	}
	out := string(res.Stdout)
	if !strings.Contains(out, "glibc") || !strings.Contains(out, "apt ") || !strings.Contains(out, "Debian") {
		t.Fatalf("unexpected Debian output:\n%s", out)
	}

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancelShut()
	exitRes, err := vm.Shutdown(shutCtx)
	if err != nil {
		t.Fatalf("Debian Shutdown: %v", err)
	}
	if exitRes.Reason != ExitPoweroff || exitRes.Code != 0 {
		t.Fatalf("Debian Shutdown got %+v, want ExitPoweroff/0", exitRes)
	}
}

func TestG1_InteractivePTYResizeCtrlCAndCancel(t *testing.T) {
	defer goleak.VerifyNone(t)

	vm, err := Start(context.Background(), Config{
		Distro:    "alpine",
		MemoryMiB: 512,
	})
	if err != nil {
		t.Fatalf("Start Alpine: %v", err)
	}
	defer vm.Close()

	openCtx, cancelOpen := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancelOpen()

	sess, err := vm.OpenPTY(openCtx, PTYOptions{
		Cols: 80,
		Rows: 24,
		Term: "xterm-256color",
	})
	if err != nil {
		t.Fatalf("OpenPTY: %v", err)
	}
	defer sess.Close()

	inR, inW := io.Pipe()
	out := newSyncCollector()

	var cols atomic.Int32
	var rows atomic.Int32
	cols.Store(80)
	rows.Store(24)

	attachCtx, cancelAttach := context.WithCancel(context.Background())
	attachDone := make(chan error, 1)
	go func() {
		_, err := kwtty.AttachStreams(
			attachCtx,
			sess,
			inR,
			out,
			func() (int, int, error) {
				return int(cols.Load()), int(rows.Load()), nil
			},
			func() { _ = inR.Close() },
		)
		attachDone <- err
	}()

	// Wait for login shell prompt (Alpine prints an ANSI-colored prompt with "⇒").
	promptOut := out.WaitFor(t, regexp.MustCompile(`(\$|#|⇒)`), 20*time.Second)
	if !strings.Contains(promptOut, "\x1b[") {
		t.Logf("note: prompt did not contain ANSI color escape: %q", promptOut)
	}

	// Verify TERM and initial stty size.
	_, _ = inW.Write([]byte("echo TERM=$TERM; stty size\n"))
	out.WaitFor(t, regexp.MustCompile(`TERM=xterm-256color[\s\S]*24 80`), 10*time.Second)

	// Verify resize polling triggers SIGWINCH and updates stty size to 43 132.
	_, _ = inW.Write([]byte("sh -c 'trap \"echo WINCH_GOT; exit 0\" WINCH; echo READY_WINCH; sleep 10 & wait'\n"))
	out.WaitFor(t, regexp.MustCompile(`READY_WINCH`), 10*time.Second)
	cols.Store(132)
	rows.Store(43)
	out.WaitFor(t, regexp.MustCompile(`WINCH_GOT`), 10*time.Second)
	_, _ = inW.Write([]byte("stty size\n"))
	out.WaitFor(t, regexp.MustCompile(`43 132`), 10*time.Second)

	// Verify Ctrl-C interrupts a blocking foreground command.
	_, _ = inW.Write([]byte("sleep 30 && printf '%s%s\\n' SHOULD_NOT _PRINT\n"))
	out.WaitFor(t, regexp.MustCompile(`sleep 30`), 5*time.Second)
	time.Sleep(200 * time.Millisecond)
	_, _ = inW.Write([]byte{0x03})
	_, _ = inW.Write([]byte("echo AFTER_CTRLC\n"))
	out.WaitFor(t, regexp.MustCompile(`AFTER_CTRLC`), 10*time.Second)
	if strings.Contains(out.String(), "SHOULD_NOT_PRINT") {
		t.Fatal("Ctrl-C failed to interrupt sleep 30")
	}

	// Verify ctx cancellation terminates AttachStreams cleanly without goroutine leaks.
	cancelAttach()
	_ = inW.Close()
	select {
	case err := <-attachDone:
		if err != context.Canceled {
			t.Fatalf("AttachStreams returned %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("AttachStreams did not exit promptly after context cancel")
	}

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelShut()
	_, _ = vm.Shutdown(shutCtx)
}

func TestG1_SMP4ConcurrentExecAndDiskIO(t *testing.T) {
	defer goleak.VerifyNone(t)

	dir := t.TempDir()
	dataImg := filepath.Join(dir, "smp4-data.img")

	vm, err := Start(context.Background(), Config{
		Distro:    "alpine",
		DataDisk:  dataImg,
		CPUs:      4,
		MemoryMiB: 512,
	})
	if err != nil {
		t.Fatalf("Start SMP-4 Alpine: %v", err)
	}
	defer vm.Close()

	// Verify 4 CPUs online first.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r0, err := vm.Exec(ctx, "nproc", nil)
	if err != nil || strings.TrimSpace(string(r0.Stdout)) != "4" {
		t.Fatalf("nproc got %q err=%v, want 4", strings.TrimSpace(string(r0.Stdout)), err)
	}

	// Run 8 concurrent Exec workers doing disk I/O + checksum + sync on /data.
	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			script := fmt.Sprintf(
				`f=/data/w%d.bin; dd if=/dev/urandom of=$f bs=4096 count=32 2>/dev/null && h1=$(sha256sum $f | awk '{print $1}') && sync && h2=$(sha256sum $f | awk '{print $1}') && [ "$h1" = "$h2" ] && echo WORKER_%d_OK`,
				id, id,
			)
			res, err := vm.Exec(ctx, "sh", []string{"-c", script}, ExecOptions{User: "root"})
			if err != nil {
				errCh <- fmt.Errorf("worker %d exec error: %w (stderr=%s)", id, err, string(res.Stderr))
				return
			}
			want := fmt.Sprintf("WORKER_%d_OK", id)
			if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), want) {
				errCh <- fmt.Errorf("worker %d failed: exit=%d stdout=%q stderr=%q", id, res.ExitCode, string(res.Stdout), string(res.Stderr))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	st := vm.BlockStats()
	if st.Writes == 0 || st.Flushes == 0 {
		t.Fatalf("expected writes & flushes in SMP4 disk I/O, got %+v", st)
	}

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelShut()
	exitRes, err := vm.Shutdown(shutCtx)
	if err != nil {
		t.Fatalf("SMP4 Shutdown: %v", err)
	}
	if exitRes.Reason != ExitPoweroff || exitRes.Code != 0 {
		t.Fatalf("SMP4 Shutdown got %+v, want ExitPoweroff/0", exitRes)
	}
}

func TestG1_StandaloneCLI(t *testing.T) {
	binName := "unkernel"
	cgoFlag := "CGO_ENABLED=1"
	if goruntime.GOOS == "windows" {
		binName = "unkernel.exe"
		cgoFlag = "CGO_ENABLED=0"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-buildvcs=false", "-o", binPath, "./cmd/unkernel")
	buildCmd.Env = append(os.Environ(), cgoFlag)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/unkernel failed: %v\n%s", err, string(out))
	}

	// Alpine 2-CPU --exec
	cmd := exec.Command(binPath, "--distro", "alpine", "--cpus", "2", "--timeout", "45s", "--exec", "uname -m && nproc && cat /etc/alpine-release")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CLI Alpine --exec failed: %v\n%s", err, string(out))
	}
	s := string(out)
	if !strings.Contains(s, "aarch64") || !strings.Contains(s, "\n2\n") {
		t.Fatalf("unexpected CLI Alpine output:\n%s", s)
	}
}
