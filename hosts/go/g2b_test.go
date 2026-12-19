// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	goruntime "runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
	"unkernel-host/internal/netdev/nat"
	"unkernel-host/internal/testnet"
)

func waitGuestDHCP(t *testing.T, ctx context.Context, vm *VM) {
	t.Helper()
	res, err := vm.Exec(ctx, "sh", []string{"-c",
		"for i in $(seq 1 40); do ip addr show eth0 | grep -q 'inet 10.0.2.15/' && exit 0; sleep 0.2; done; ip addr show eth0; exit 1",
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("guest eth0 never acquired DHCP lease 10.0.2.15: err=%v exit=%d stdout=%s stderr=%s",
			err, res.ExitCode, string(res.Stdout), string(res.Stderr))
	}
}

func TestG2b_NATLoopbackPolicyAndPortForward(t *testing.T) {
	// Start a host loopback HTTP server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("HOST_LOOPBACK_SECRET:" + r.URL.Path))
	}))
	defer srv.Close()
	_, hostPort, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	t.Run("default_blocks_loopback_and_allows_port_forward", func(t *testing.T) {
		defer func() {
			if err := goleak.Find(
				goleak.IgnoreAnyFunction("net/http.(*Server).Serve"),
				goleak.IgnoreAnyFunction("internal/poll.runtime_pollWait"),
			); err != nil {
				dumpGoroutineProfile(t)
				t.Fatalf("goroutine leak: %v", err)
			}
		}()

		natDev, err := nat.New(NATConfig{
			// AllowHostLoopback defaults to false!
			PortForwards: []PortForward{
				{HostAddr: "127.0.0.1:0", GuestPort: 8088},
			},
		})
		if err != nil {
			t.Fatalf("nat.New: %v", err)
		}

		vm, err := Start(context.Background(), Config{
			Distro:         "alpine",
			MemoryMiB:      512,
			ForceHighArena: true,
			NetDevice:      natDev,
		})
		if err != nil {
			_ = natDev.Close()
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		waitGuestDHCP(t, ctx, vm)

		// 1. Gateway ping succeeds (ARP + ICMPv4).
		res, err := vm.Exec(ctx, "ping", []string{"-c", "2", "-W", "2", "10.0.2.2"})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("ping 10.0.2.2 failed: err=%v exit=%d out=%s err=%s", err, res.ExitCode, string(res.Stdout), string(res.Stderr))
		}

		// 2. Host loopback MUST be blocked by default!
		blockedRes, err := vm.Exec(ctx, "sh", []string{"-c",
			fmt.Sprintf("wget -T 3 -qO- http://10.0.2.2:%s/secret", hostPort),
		})
		if err != nil {
			t.Fatalf("Exec blocked wget failed: %v", err)
		}
		if blockedRes.ExitCode == 0 || strings.Contains(string(blockedRes.Stdout), "HOST_LOOPBACK_SECRET") {
			t.Fatalf("SECURITY FAILURE: host loopback was NOT blocked by default! stdout=%q", string(blockedRes.Stdout))
		}
		if natDev.Stats().BlockedLoopback == 0 {
			t.Fatalf("expected BlockedLoopback > 0, got %+v", natDev.Stats())
		}

		// 3. Host -> Guest TCP port forward works!
		_, err = vm.Exec(ctx, "sh", []string{"-c",
			`setsid busybox nc -lk -p 8088 -e sh -c "printf 'HTTP/1.0 200 OK\\r\\n\\r\\nGUEST_PORTFWD_OK'" </dev/null >/dev/null 2>&1 &`,
		})
		if err != nil {
			t.Fatalf("start guest httpd: %v", err)
		}

		fwdAddr := natDev.ForwardedAddrs()[0]
		client := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		defer client.CloseIdleConnections()

		var body string
		for i := 0; i < 20; i++ {
			resp, err := client.Get("http://" + fwdAddr + "/")
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == 200 {
					body = string(b)
					break
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		if body != "GUEST_PORTFWD_OK" {
			t.Fatalf("Host->Guest port forward http://%s/ got %q, want GUEST_PORTFWD_OK", fwdAddr, body)
		}

		shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancelShut()
		_, _ = vm.Shutdown(shutCtx)
		_ = vm.Close()
	})

	t.Run("allow_host_loopback_explicit", func(t *testing.T) {
		vm, err := Start(context.Background(), Config{
			Distro:    "alpine",
			MemoryMiB: 512,
			NAT: &NATConfig{
				AllowHostLoopback: true,
			},
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		waitGuestDHCP(t, ctx, vm)

		res, err := vm.Exec(ctx, "sh", []string{"-c",
			fmt.Sprintf("wget -T 5 -qO- http://10.0.2.2:%s/ip && echo '' && wget -T 5 -qO- http://host.unkernel.internal:%s/dns", hostPort, hostPort),
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("allowed loopback wget failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, string(res.Stdout), string(res.Stderr))
		}
		out := string(res.Stdout)
		if !strings.Contains(out, "HOST_LOOPBACK_SECRET:/ip") || !strings.Contains(out, "HOST_LOOPBACK_SECRET:/dns") {
			t.Fatalf("unexpected loopback output: %q", out)
		}

		shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancelShut()
		_, _ = vm.Shutdown(shutCtx)
		_ = vm.Close()
	})
}

func TestG2b_NATExternalInternetAccess(t *testing.T) {
	defer func() {
		if err := goleak.Find(); err != nil {
			dumpGoroutineProfile(t)
			t.Fatalf("goroutine leak after external internet test: %v", err)
		}
	}()

	// Default AllowHostLoopback=false: verify real external DNS + HTTPS via apk update!
	vm, err := Start(context.Background(), Config{
		Distro:    "alpine",
		MemoryMiB: 512,
		NAT:       &NATConfig{},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer vm.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	waitGuestDHCP(t, ctx, vm)

	host, update, err := testnet.Alpine()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Alpine HTTPS host: %s", host)
	res, err := vm.Exec(ctx, "sh", []string{"-c", update}, ExecOptions{User: "root"})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("apk update failed: err=%v exit=%d\nstdout:\n%s\nstderr:\n%s",
			err, res.ExitCode, string(res.Stdout), string(res.Stderr))
	}
	out := string(res.Stdout)
	if !strings.Contains(out, "OK:") {
		t.Fatalf("expected apk update OK, got:\n%s", out)
	}
	t.Logf("apk update output:\n%s", strings.TrimSpace(out))

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelShut()
	_, _ = vm.Shutdown(shutCtx)
	_ = vm.Close()
}

func TestG2b_NAT20RoundsZeroLeakHardGate(t *testing.T) {
	// Dedicated local HTTP server for deterministic, fast 20-round networking stress.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			_, _ = w.Write([]byte("ROUND_OK"))
		}),
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(ln)
	}()
	stopSrv := func() {
		_ = srv.Close()
		<-srvDone
	}
	defer stopSrv()

	_, hostPort, _ := net.SplitHostPort(ln.Addr().String())

	runRound := func(round int) {
		vm, err := Start(context.Background(), Config{
			Distro:    "alpine",
			MemoryMiB: 256,
			NAT: &NATConfig{
				AllowHostLoopback: true,
				PortForwards: []PortForward{
					{HostAddr: "127.0.0.1:0", GuestPort: 8088},
				},
			},
		})
		if err != nil {
			t.Fatalf("round %d Start: %v", round, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		waitGuestDHCP(t, ctx, vm)
		res, err := vm.Exec(ctx, "sh", []string{"-c",
			fmt.Sprintf("wget -T 5 -qO- http://host.unkernel.internal:%s/r%d", hostPort, round),
		})
		cancel()
		if err != nil || res.ExitCode != 0 || string(res.Stdout) != "ROUND_OK" {
			_ = vm.Close()
			t.Fatalf("round %d NAT traffic failed: err=%v exit=%d stdout=%q stderr=%q",
				round, err, res.ExitCode, string(res.Stdout), string(res.Stderr))
		}
		if err := vm.Close(); err != nil {
			t.Fatalf("round %d Close: %v", round, err)
		}
	}

	// 2 warmup rounds to establish steady baseline.
	runRound(-2)
	runRound(-1)
	goruntime.GC()
	debug.FreeOSMemory()
	time.Sleep(100 * time.Millisecond)

	before := sampleProcMetrics(t)

	// 20 measured rounds: create -> DHCP + DNS + TCP NAT -> Close()
	for i := 0; i < 20; i++ {
		runRound(i)
	}

	stopSrv()
	goruntime.GC()
	debug.FreeOSMemory()
	time.Sleep(150 * time.Millisecond)

	after := sampleProcMetrics(t)
	handleDelta := int64(after.Handles) - int64(before.Handles)
	threadDelta := after.Threads - before.Threads
	memDelta := after.PrivateMiB - before.PrivateMiB

	t.Logf("G2b 20-round NAT hard gate metrics: handles %d->%d (delta=%d), threads %d->%d (delta=%d), privateMiB %.2f->%.2f (delta=%.2f MiB)",
		before.Handles, after.Handles, handleDelta,
		before.Threads, after.Threads, threadDelta,
		before.PrivateMiB, after.PrivateMiB, memDelta)

	if err := goleak.Find(); err != nil {
		dumpGoroutineProfile(t)
		t.Fatalf("G2b 20-round goroutine leak: %v", err)
	}
	if handleDelta > 20 {
		t.Fatalf("G2b Win32 handle leak: delta=%d (before=%d after=%d)", handleDelta, before.Handles, after.Handles)
	}
	if threadDelta > 4 {
		t.Fatalf("G2b Win32 thread leak: delta=%d (before=%d after=%d)", threadDelta, before.Threads, after.Threads)
	}
	if memDelta > 64 {
		t.Fatalf("G2b memory leak: delta=%.2f MiB (before=%.2f after=%.2f)", memDelta, before.PrivateMiB, after.PrivateMiB)
	}
}
