// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func runMultiMountSuite(t *testing.T, distro string) {
	t.Helper()
	defer goleak.VerifyNone(t)

	rwDir := t.TempDir()
	roDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rwDir, "host_seed.txt"), []byte("FROM_HOST_RW\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roDir, "ro_seed.txt"), []byte("FROM_HOST_RO\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	vm, err := Start(context.Background(), Config{
		Distro:         distro,
		MemoryMiB:      512,
		ForceHighArena: true,
	})
	if err != nil {
		t.Fatalf("Start %s: %v", distro, err)
	}
	defer vm.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Mount two host directories concurrently!
	var wg sync.WaitGroup
	var mRW, mRO *Mount
	var errRW, errRO error
	wg.Add(2)
	go func() {
		defer wg.Done()
		mRW, errRW = vm.Mount(ctx, MountConfig{HostPath: rwDir, GuestPath: "/mnt/rw"})
	}()
	go func() {
		defer wg.Done()
		mRO, errRO = vm.Mount(ctx, MountConfig{HostPath: roDir, GuestPath: "/mnt/ro", ReadOnly: true})
	}()
	wg.Wait()
	if errRW != nil {
		t.Fatalf("%s mount /mnt/rw failed: %v", distro, errRW)
	}
	if errRO != nil {
		t.Fatalf("%s mount /mnt/ro failed: %v", distro, errRO)
	}

	// 2. Read, create, mkdir, rename, delete + real-time host sync.
	res, err := vm.Exec(ctx, "sh", []string{"-c", strings.Join([]string{
		"set -e",
		"cat /mnt/rw/host_seed.txt",
		"cat /mnt/ro/ro_seed.txt",
		"printf 'GUEST_CREATED\n' > /mnt/rw/new.txt",
		"mkdir -p /mnt/rw/sub/deep",
		"printf 'DEEP_DATA\n' > /mnt/rw/sub/deep/a.txt",
		"mv /mnt/rw/sub/deep/a.txt /mnt/rw/sub/deep/b.txt",
		"printf 'TEMP\n' > /mnt/rw/todelete.txt",
		"rm /mnt/rw/todelete.txt",
		"ls -la /mnt/rw",
	}, "\n")}, ExecOptions{User: "root"})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%s RW ops failed: err=%v exit=%d stdout=%s stderr=%s", distro, err, res.ExitCode, string(res.Stdout), string(res.Stderr))
	}
	if !strings.Contains(string(res.Stdout), "FROM_HOST_RW") || !strings.Contains(string(res.Stdout), "FROM_HOST_RO") {
		t.Fatalf("%s missing seed file contents:\n%s", distro, string(res.Stdout))
	}

	// Verify real-time sync on Windows host filesystem.
	gotNew, err := os.ReadFile(filepath.Join(rwDir, "new.txt"))
	if err != nil || string(gotNew) != "GUEST_CREATED\n" {
		t.Fatalf("%s host new.txt = %q err=%v", distro, string(gotNew), err)
	}
	gotMoved, err := os.ReadFile(filepath.Join(rwDir, "sub", "deep", "b.txt"))
	if err != nil || string(gotMoved) != "DEEP_DATA\n" {
		t.Fatalf("%s host sub/deep/b.txt = %q err=%v", distro, string(gotMoved), err)
	}
	if _, err := os.Stat(filepath.Join(rwDir, "todelete.txt")); !os.IsNotExist(err) {
		t.Fatalf("%s todelete.txt still exists on host", distro)
	}

	// Host -> Guest live visibility check (write new file on host, read from guest).
	if err := os.WriteFile(filepath.Join(rwDir, "live_host.txt"), []byte("LIVE_SYNC_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	liveRes, err := vm.Exec(ctx, "cat", []string{"/mnt/rw/live_host.txt"})
	if err != nil || liveRes.ExitCode != 0 || strings.TrimSpace(string(liveRes.Stdout)) != "LIVE_SYNC_OK" {
		t.Fatalf("%s live host->guest sync failed: err=%v exit=%d out=%q err=%q", distro, err, liveRes.ExitCode, string(liveRes.Stdout), string(liveRes.Stderr))
	}

	// 3. :ro mount MUST reject writes with EROFS ("Read-only file system").
	roRes, err := vm.Exec(ctx, "sh", []string{"-c", "(echo NO > /mnt/ro/forbidden.txt) 2>&1; echo EXIT=$?"}, ExecOptions{User: "root"})
	if err != nil {
		t.Fatalf("%s ro write exec: %v", distro, err)
	}
	roOut := string(roRes.Stdout) + string(roRes.Stderr)
	if !strings.Contains(roOut, "Read-only file system") || strings.Contains(roOut, "EXIT=0") {
		t.Fatalf("%s :ro mount did not reject write with EROFS: %q", distro, roOut)
	}
	if _, err := os.Stat(filepath.Join(roDir, "forbidden.txt")); !os.IsNotExist(err) {
		t.Fatalf("%s :ro mount allowed file creation!", distro)
	}

	// 4. Duplicate attach to the same Export MUST be rejected with EBUSY (errno 16).
	dupRes, err := vm.Exec(ctx, "/usr/bin/kwbox", []string{"9p", mRW.ExportName(), "/mnt/dup_rw"}, ExecOptions{User: "root"})
	if err != nil {
		t.Fatalf("%s duplicate attach exec: %v", distro, err)
	}
	dupOut := string(dupRes.Stdout) + string(dupRes.Stderr)
	if dupRes.ExitCode == 0 || (!strings.Contains(dupOut, "errno 16") && !strings.Contains(strings.ToLower(dupOut), "busy")) {
		t.Fatalf("%s duplicate attach was not rejected with EBUSY: exit=%d out=%q", distro, dupRes.ExitCode, dupOut)
	}

	// 5. Windows reserved names, colon ADS, and escaping symlinks MUST be rejected.
	secRes, err := vm.Exec(ctx, "sh", []string{"-c", strings.Join([]string{
		"for bad in CON NUL AUX.txt COM1 LPT1.log 'bad:ads'; do",
		"  if touch \"/mnt/rw/$bad\" 2>/dev/null; then echo \"BAD_ALLOWED:$bad\"; exit 1; fi",
		"done",
		"if ln -s /etc/passwd /mnt/rw/abs_esc 2>/dev/null; then echo 'ABS_LINK_ALLOWED'; exit 1; fi",
		"if ln -s ../../outside.txt /mnt/rw/rel_esc 2>/dev/null; then echo 'REL_LINK_ALLOWED'; exit 1; fi",
		"echo SEC_ALL_BLOCKED",
	}, "\n")}, ExecOptions{User: "root"})
	if err != nil || secRes.ExitCode != 0 || !strings.Contains(string(secRes.Stdout), "SEC_ALL_BLOCKED") {
		t.Fatalf("%s security checks failed: err=%v exit=%d stdout=%q stderr=%q", distro, err, secRes.ExitCode, string(secRes.Stdout), string(secRes.Stderr))
	}

	// 6. Clean unmount of both mounts.
	if err := mRW.Unmount(ctx); err != nil {
		t.Fatalf("%s unmount /mnt/rw: %v", distro, err)
	}
	if err := mRO.Unmount(ctx); err != nil {
		t.Fatalf("%s unmount /mnt/ro: %v", distro, err)
	}

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelShut()
	if _, err := vm.Shutdown(shutCtx); err != nil {
		t.Fatalf("%s Shutdown: %v", distro, err)
	}
	_ = vm.Close()
}

func TestG3_MultiMountAlpineAndDebianRealTimeSync(t *testing.T) {
	t.Run("alpine", func(t *testing.T) {
		runMultiMountSuite(t, "alpine")
	})
	t.Run("debian", func(t *testing.T) {
		if _, err := findArtifact(filepath.Join("vendor", "build", "distro", "debian.erofs")); err != nil {
			t.Skip("debian.erofs not present")
		}
		runMultiMountSuite(t, "debian")
	})
}

func TestG3_SMP4ConcurrentRWAndRepeatedMountUnmountZeroLeak(t *testing.T) {
	defer func() {
		if err := goleak.Find(); err != nil {
			dumpGoroutineProfile(t)
			t.Fatalf("G3 SMP4 goroutine leak: %v", err)
		}
	}()

	hostDir := t.TempDir()
	vm, err := Start(context.Background(), Config{
		Distro:    "alpine",
		CPUs:      4,
		MemoryMiB: 512,
	})
	if err != nil {
		t.Fatalf("Start SMP4 Alpine: %v", err)
	}
	defer vm.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 1. Mount and run 8 concurrent guest workers across 4 vCPUs doing 9P create/write/rename/read/sha256/unlink.
	m, err := vm.Mount(ctx, MountConfig{HostPath: hostDir, GuestPath: "/mnt/smp"})
	if err != nil {
		t.Fatalf("Mount /mnt/smp: %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			script := fmt.Sprintf(`set -e
f=/mnt/smp/w%d.tmp
f2=/mnt/smp/w%d.bin
dd if=/dev/urandom of=$f bs=4096 count=16 2>/dev/null
h1=$(sha256sum $f | awk '{print $1}')
mv $f $f2
h2=$(sha256sum $f2 | awk '{print $1}')
[ "$h1" = "$h2" ]
rm $f2
echo SMP9P_%d_OK`, id, id, id)
			res, err := vm.Exec(ctx, "sh", []string{"-c", script}, ExecOptions{User: "root"})
			if err != nil {
				errCh <- fmt.Errorf("worker %d exec err: %w", id, err)
				return
			}
			want := fmt.Sprintf("SMP9P_%d_OK", id)
			if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), want) {
				errCh <- fmt.Errorf("worker %d failed: exit=%d out=%q err=%q", id, res.ExitCode, string(res.Stdout), string(res.Stderr))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if err := m.Unmount(ctx); err != nil {
		t.Fatalf("initial unmount: %v", err)
	}

	// 2. Repeated mount -> read/write -> unmount cycles (5 rounds) on the same 4-core VM.
	for round := 0; round < 5; round++ {
		rm, err := vm.Mount(ctx, MountConfig{HostPath: hostDir, GuestPath: "/mnt/cycle"})
		if err != nil {
			t.Fatalf("cycle %d Mount: %v", round, err)
		}
		res, err := vm.Exec(ctx, "sh", []string{"-c", fmt.Sprintf("echo ROUND_%d > /mnt/cycle/r.txt && cat /mnt/cycle/r.txt", round)}, ExecOptions{User: "root"})
		if err != nil || res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != fmt.Sprintf("ROUND_%d", round) {
			t.Fatalf("cycle %d rw failed: err=%v exit=%d out=%q err=%q", round, err, res.ExitCode, string(res.Stdout), string(res.Stderr))
		}
		if err := rm.Unmount(ctx); err != nil {
			t.Fatalf("cycle %d Unmount: %v", round, err)
		}
	}

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelShut()
	if _, err := vm.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	_ = vm.Close()
}

func TestG3_CLIMountFlag(t *testing.T) {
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
		t.Fatalf("build CLI: %v\n%s", err, string(out))
	}

	rwDir := t.TempDir()
	roDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(roDir, "hello.txt"), []byte("CLI_9P_RO_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(binPath,
		"--distro", "alpine",
		"--no-net",
		"--mount", rwDir+":/mnt/rw",
		"--mount", roDir+":/mnt/ro:ro",
		"--timeout", "45s",
		"--exec", "cat /mnt/ro/hello.txt && echo CLI_9P_RW_OK > /mnt/rw/out.txt",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CLI --mount failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "CLI_9P_RO_OK") {
		t.Fatalf("unexpected CLI output: %q", string(out))
	}
	got, err := os.ReadFile(filepath.Join(rwDir, "out.txt"))
	if err != nil || strings.TrimSpace(string(got)) != "CLI_9P_RW_OK" {
		t.Fatalf("CLI host sync file = %q err=%v", string(got), err)
	}
}
