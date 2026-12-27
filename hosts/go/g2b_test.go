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

	// Exercise the NAT resolver independently of the Alpine mirror.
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

	t.Run("DNS", func(t *testing.T) {
		const domain = "www.bing.com"
		const resolver = "10.0.2.3"
		// NAT makes one upstream attempt per packet. Retry only a transient
		// SERVFAIL in the guest, and still require a real IPv4 answer.
		query, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		var res ExecResult
		var err error
		for attempt := 1; attempt <= 3; attempt++ {
			res, err = vm.Exec(query, "timeout", []string{"15", "nslookup", "-type=A", domain, resolver})
			if err != nil || res.ExitCode == 0 || !strings.Contains(string(res.Stdout), "SERVFAIL") {
				break
			}
			t.Logf("DNS attempt %d returned SERVFAIL", attempt)
		}
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("nslookup %s failed: err=%v exit=%d\nstdout:\n%s\nstderr:\n%s",
				domain, err, res.ExitCode, res.Stdout, res.Stderr)
		}
		// BusyBox also prints the resolver's own address before the answer.
		for _, field := range strings.Fields(string(res.Stdout)) {
			if ip := net.ParseIP(field); ip.To4() != nil && field != resolver {
				t.Logf("%s resolved to %s", domain, ip)
				return
			}
		}
		t.Fatalf("no IPv4 answer for %s:\n%s", domain, res.Stdout)
	})

	t.Run("AlpineHTTPS", func(t *testing.T) {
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
	})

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

func findHostNonLoopbackIPv6() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var ula string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			if ip == nil || ip.To4() != nil {
				continue
			}
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			// Verify we can actually bind+dial this IPv6 address locally.
			ln, lerr := net.Listen("tcp6", net.JoinHostPort(ip.String(), "0"))
			if lerr != nil {
				continue
			}
			_ = ln.Close()
			if ip[0]&0xe0 == 0x20 {
				return ip.String() // prefer global unicast (2000::/3)
			}
			if ula == "" {
				ula = ip.String()
			}
		}
	}
	return ula
}

func waitGuestIPv6SLAAC(t *testing.T, ctx context.Context, vm *VM) {
	t.Helper()
	res, err := vm.Exec(ctx, "sh", []string{"-c",
		"for i in $(seq 1 60); do " +
			"if ip addr show dev eth0 | grep -q 'fd00:10:0:2:' && " +
			"! ip addr show dev eth0 | grep -q 'tentative' && " +
			"ip -6 route | grep -q '^default '; then exit 0; fi; " +
			"sleep 0.2; done; ip addr show dev eth0; ip -6 route; exit 1",
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("guest eth0 never acquired SLAAC IPv6: err=%v exit=%d stdout=%s stderr=%s",
			err, res.ExitCode, string(res.Stdout), string(res.Stderr))
	}
}

func TestG2b_NATIPv6(t *testing.T) {
	defer func() {
		if err := goleak.Find(); err != nil {
			dumpGoroutineProfile(t)
			t.Fatalf("goroutine leak after IPv6 NAT test: %v", err)
		}
	}()

	// 1. Verify IPv6 is disabled by default (no SLAAC fd00:10:0:2::/64).
	t.Run("disabled_by_default", func(t *testing.T) {
		vm, err := Start(context.Background(), Config{
			Distro:    "alpine",
			MemoryMiB: 512,
			NAT:       &NATConfig{},
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		waitGuestDHCP(t, ctx, vm)
		res, err := vm.Exec(ctx, "sh", []string{"-c", "ip addr show dev eth0"})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("ip -6 addr failed: err=%v exit=%d", err, res.ExitCode)
		}
		if strings.Contains(string(res.Stdout), "fd00:10:0:2:") {
			t.Fatalf("unexpected SLAAC IPv6 when IPv6=false: %s", string(res.Stdout))
		}
		shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancelShut()
		_, _ = vm.Shutdown(shutCtx)
	})

	// Start IPv6 loopback HTTP + UDP servers on [::1]:0.
	loopLn, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6 [::1]:0: %v", err)
	}
	loopSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "HOST_V6_LOOPBACK:%s", r.URL.Path)
	})}
	go func() { _ = loopSrv.Serve(loopLn) }()
	defer func() { _ = loopSrv.Close(); _ = loopLn.Close() }()
	_, loopPort, _ := net.SplitHostPort(loopLn.Addr().String())

	loopUDP, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen udp6 [::1]:0: %v", err)
	}
	defer loopUDP.Close()
	go func() {
		buf := make([]byte, 256)
		for {
			n, addr, err := loopUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = loopUDP.WriteTo(buf[:n], addr)
		}
	}()
	_, loopUDPPort, _ := net.SplitHostPort(loopUDP.LocalAddr().String())

	// Also start concrete non-loopback IPv6 HTTP + UDP servers if host has one.
	concreteIP := findHostNonLoopbackIPv6()
	var concretePort, concreteUDPPort string
	if concreteIP != "" {
		t.Logf("using concrete host IPv6 address: %s", concreteIP)
		cLn, err := net.Listen("tcp6", net.JoinHostPort(concreteIP, "0"))
		if err != nil {
			t.Fatalf("listen tcp6 [%s]:0: %v", concreteIP, err)
		}
		cSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "HOST_V6_CONCRETE:%s", r.URL.Path)
		})}
		go func() { _ = cSrv.Serve(cLn) }()
		defer func() { _ = cSrv.Close(); _ = cLn.Close() }()
		_, concretePort, _ = net.SplitHostPort(cLn.Addr().String())

		cUDP, err := net.ListenPacket("udp6", net.JoinHostPort(concreteIP, "0"))
		if err != nil {
			t.Fatalf("listen udp6 [%s]:0: %v", concreteIP, err)
		}
		defer cUDP.Close()
		go func() {
			buf := make([]byte, 256)
			for {
				n, addr, err := cUDP.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = cUDP.WriteTo(buf[:n], addr)
			}
		}()
		_, concreteUDPPort, _ = net.SplitHostPort(cUDP.LocalAddr().String())
	} else {
		t.Log("no non-loopback host IPv6 address found; skipping concrete IPv6 subcheck")
	}

	// 2. IPv6 enabled, AllowHostLoopback=false: loopback denied, concrete IPv6 allowed!
	t.Run("deny_loopback_allow_concrete", func(t *testing.T) {
		vm, err := Start(context.Background(), Config{
			Distro:    "alpine",
			MemoryMiB: 512,
			NAT: &NATConfig{
				IPv6:              true,
				AllowHostLoopback: false,
			},
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		waitGuestDHCP(t, ctx, vm)
		waitGuestIPv6SLAAC(t, ctx, vm)

		// Gateway ICMPv6 echo must work.
		res, err := vm.Exec(ctx, "ping", []string{"-6", "-c", "2", "-W", "2", "fd00:10:0:2::2"})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("ping6 fd00:10:0:2::2 failed: err=%v exit=%d out=%s err=%s", err, res.ExitCode, res.Stdout, res.Stderr)
		}

		// Host IPv6 loopback alias MUST be blocked by default.
		blocked, err := vm.Exec(ctx, "sh", []string{"-c",
			fmt.Sprintf("wget -T 3 -qO- 'http://[fd00:10:0:2::2]:%s/secret'", loopPort),
		})
		if err == nil && blocked.ExitCode == 0 && strings.Contains(string(blocked.Stdout), "HOST_V6_LOOPBACK") {
			t.Fatalf("SECURITY FAILURE: IPv6 host loopback was NOT blocked! out=%q", string(blocked.Stdout))
		}
		if vm.natDev.Stats().BlockedLoopback == 0 {
			t.Fatalf("expected BlockedLoopback > 0, got %+v", vm.natDev.Stats())
		}

		// Concrete non-loopback IPv6 TCP + UDP MUST succeed even with AllowHostLoopback=false.
		if concreteIP != "" {
			cRes, err := vm.Exec(ctx, "sh", []string{"-c",
				fmt.Sprintf("wget -T 5 -qO- 'http://[%s]:%s/v6tcp'", concreteIP, concretePort),
			})
			if err != nil || cRes.ExitCode != 0 || !strings.Contains(string(cRes.Stdout), "HOST_V6_CONCRETE:/v6tcp") {
				t.Fatalf("concrete IPv6 TCP failed: err=%v exit=%d out=%q err=%q", err, cRes.ExitCode, cRes.Stdout, cRes.Stderr)
			}
			uRes, err := vm.Exec(ctx, "sh", []string{"-c",
				fmt.Sprintf("echo UDP6_CONCRETE_OK | nc -u -w 2 %s %s; true", concreteIP, concreteUDPPort),
			})
			if err != nil || !strings.Contains(string(uRes.Stdout), "UDP6_CONCRETE_OK") {
				t.Fatalf("concrete IPv6 UDP failed: err=%v exit=%d out=%q err=%q", err, uRes.ExitCode, uRes.Stdout, uRes.Stderr)
			}

			// Wait past Linux's 5s NUD DELAY->PROBE cycle to ensure unicast NS probes
			// receive a Neighbor Advertisement with R=1 (keeping default route alive).
			nudRes, err := vm.Exec(ctx, "sh", []string{"-c",
				fmt.Sprintf("sleep 7 && ip -6 route && echo '---NEIGH---' && ip -6 neigh && wget -T 5 -qO- 'http://[%s]:%s/after_nud'", concreteIP, concretePort),
			})
			if err != nil || nudRes.ExitCode != 0 ||
				!strings.Contains(string(nudRes.Stdout), "default via fe80::5054:ff:fe12:3402") ||
				!strings.Contains(string(nudRes.Stdout), "router") ||
				!strings.Contains(string(nudRes.Stdout), "HOST_V6_CONCRETE:/after_nud") {
				t.Fatalf("IPv6 default route lost after NUD probe: err=%v exit=%d out=%q err=%q", err, nudRes.ExitCode, nudRes.Stdout, nudRes.Stderr)
			}
		}

		shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancelShut()
		_, _ = vm.Shutdown(shutCtx)
	})

	// 3. IPv6 enabled, AllowHostLoopback=true: loopback TCP6 + UDP6 + AAAA DNS all work!
	t.Run("allow_host_loopback_v6", func(t *testing.T) {
		vm, err := Start(context.Background(), Config{
			Distro:    "alpine",
			MemoryMiB: 512,
			NAT: &NATConfig{
				IPv6:              true,
				AllowHostLoopback: true,
			},
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer vm.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		waitGuestDHCP(t, ctx, vm)
		waitGuestIPv6SLAAC(t, ctx, vm)

		res, err := vm.Exec(ctx, "sh", []string{"-c",
			fmt.Sprintf("nslookup -type=AAAA host.unkernel.internal 10.0.2.3 && "+
				"wget -T 5 -qO- 'http://[fd00:10:0:2::2]:%s/v6loop' && echo '' && "+
				"echo UDP6_LOOP_OK | nc -u -w 2 fd00:10:0:2::2 %s; true",
				loopPort, loopUDPPort),
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("IPv6 loopback test failed: err=%v exit=%d out=%q err=%q", err, res.ExitCode, res.Stdout, res.Stderr)
		}
		out := string(res.Stdout)
		if !strings.Contains(out, "fd00:10:0:2::2") ||
			!strings.Contains(out, "HOST_V6_LOOPBACK:/v6loop") ||
			!strings.Contains(out, "UDP6_LOOP_OK") {
			t.Fatalf("unexpected IPv6 loopback output: %q", out)
		}

		// Also verify DNS over IPv6 ([fd00:10:0:2::3]:53).
		dns6, err := vm.Exec(ctx, "nslookup", []string{"-type=AAAA", "host.unkernel.internal", "fd00:10:0:2::3"})
		if err != nil || dns6.ExitCode != 0 || !strings.Contains(string(dns6.Stdout), "fd00:10:0:2::2") {
			t.Fatalf("DNS over IPv6 failed: err=%v exit=%d out=%q err=%q", err, dns6.ExitCode, dns6.Stdout, dns6.Stderr)
		}

		shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancelShut()
		_, _ = vm.Shutdown(shutCtx)
	})
}
