// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"time"

	uk "unkernel-host"
	"unkernel-host/internal/disk"
	"unkernel-host/internal/netdev/nat"
	"unkernel-host/internal/runtime"
	"unkernel-host/internal/testnet"
)

// Drop guest traffic without changing the phone's network settings.
type testLink struct {
	*nat.Device
	offline atomic.Bool
}

func (l *testLink) Send(frame []byte) {
	if !l.offline.Load() {
		l.Device.Send(frame)
	}
}

type shell struct {
	*uk.PTYSession
	data chan string
	rest string
	ctx  context.Context
}

func openShell(ctx context.Context, vm *uk.VM) (*shell, error) {
	s, err := vm.OpenPTY(ctx, uk.PTYOptions{Term: "xterm-256color", Rows: 24, Cols: 80})
	if err != nil {
		return nil, err
	}
	sh := &shell{s, make(chan string, 16), "", ctx}
	go func() {
		defer close(sh.data)
		buf := make([]byte, 4096)
		for {
			n, err := s.Read(buf)
			if n > 0 {
				select {
				case sh.data <- string(buf[:n]):
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return sh, nil
}

func (sh *shell) command(cmd string, markers ...string) error {
	if n, err := sh.Write([]byte(cmd)); err != nil || n != len(cmd) {
		return fmt.Errorf("PTY write %d: %v", n, err)
	}
	timer := time.NewTimer(35 * time.Second)
	defer timer.Stop()
	for _, m := range markers {
		for !strings.Contains(sh.rest, m) {
			select {
			case s, ok := <-sh.data:
				if !ok {
					return fmt.Errorf("PTY closed before %q", m)
				}
				fmt.Printf("PTY %q\n", s)
				sh.rest += s
				if len(sh.rest) > 65536 {
					return fmt.Errorf("PTY output limit")
				}
			case <-timer.C:
				return fmt.Errorf("PTY timeout waiting for %q", m)
			case <-sh.ctx.Done():
				return sh.ctx.Err()
			}
		}
		sh.rest = strings.SplitN(sh.rest, m, 2)[1]
	}
	return nil
}

func run(ctx context.Context, vm *uk.VM, cmd string, markers ...string) error {
	r, err := vm.Exec(ctx, "sh", []string{"-c", cmd}, uk.ExecOptions{User: "root"})
	if err != nil {
		return err
	}
	fmt.Printf("EXEC %s rc=%d out=%q err=%q\n", cmd, r.ExitCode, r.Stdout, r.Stderr)
	if r.ExitCode != 0 {
		return fmt.Errorf("guest command exited %d", r.ExitCode)
	}
	for _, m := range markers {
		if !strings.Contains(string(r.Stdout), m) {
			return fmt.Errorf("missing %q", m)
		}
	}
	return nil
}

func check(cfg uk.Config, mode string) error {
	if mode == "stress" || mode == "cycles" || mode == "trial" {
		return endurance(cfg, mode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 140*time.Second)
	defer cancel()
	fmt.Printf("VM ram=%d cpus=%d mode=%s\n", cfg.MemoryMiB, cfg.CPUs, mode)
	var link *testLink
	if mode == "public" || mode == "allow" || mode == "deny" || mode == "ipv6-allow" || mode == "ipv6-deny" {
		opts := *cfg.NAT
		opts.AllowHostLoopback = mode == "allow" || mode == "ipv6-allow"
		opts.IPv6 = mode == "ipv6-allow" || mode == "ipv6-deny"
		dev, err := nat.New(opts)
		if err != nil {
			return err
		}
		link = &testLink{Device: dev}
		cfg.NetDevice = link
		defer func() { fmt.Println("NAT", link.Stats()) }()
	}
	vm, err := uk.Start(ctx, cfg)
	if err != nil {
		return err
	}
	defer vm.Close()
	s, err := openShell(ctx, vm)
	if err != nil {
		return err
	}
	defer s.Close()
	if err = s.command("echo TERM=$TERM; stty size; tty; printf '%s%s\\n' 中 文\n", "TERM=xterm-256color", "24 80", "/dev/pts/", "中文"); err != nil {
		return err
	}
	if err = s.Resize(43, 132); err != nil {
		return err
	}
	if err = s.command("stty size; echo start''ing; sleep 30\n", "43 132", "starting"); err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	if err = s.command("\x03"); err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	if err = s.command("echo INT=$?\n", "INT=130"); err != nil {
		return err
	}
	if err = s.Close(); err != nil {
		return err
	}
	s, err = openShell(ctx, vm)
	if err != nil {
		return err
	}
	defer s.Close()
	if err = s.command("echo re''opened\n", "reopened"); err != nil {
		return err
	}
	fmt.Println("PASS PTY")
	if mode == "write" {
		if err = run(ctx, vm, "echo ios-persistent >/data/ios-check && sync"); err != nil {
			return err
		}
	} else if mode != "ipv6-allow" && mode != "ipv6-deny" {
		if err = run(ctx, vm, "cat /data/ios-check", "ios-persistent"); err != nil {
			return err
		}
	}
	if err = run(ctx, vm, "ip -4 addr show eth0; ip route; cat /etc/resolv.conf", "10.0.2.15/24", "default via 10.0.2.2", "10.0.2.3"); err != nil {
		return err
	}
	if mode == "allow" || mode == "deny" {
		if err = controlled(ctx, vm, link, mode == "allow"); err != nil {
			return err
		}
	}
	if mode == "ipv6-allow" || mode == "ipv6-deny" {
		if err = controlledIPv6(ctx, vm, link, mode == "ipv6-allow"); err != nil {
			return err
		}
	}
	if mode == "public" {
		if err = internet(ctx, vm, s, link); err != nil {
			return err
		}
	}
	var held, corrupt atomic.Uint64
	if mode == "mixed" {
		hook := func(rt *runtime.VM, gpa, length uint64) {
			view, handle, err := rt.RetainView(gpa, length)
			if err != nil {
				corrupt.Add(1)
				return
			}
			defer rt.ReleaseBlock(handle)
			before := crc32.ChecksumIEEE(view)
			if held.Add(1) == 1 {
				time.Sleep(3 * time.Second)
			} else {
				time.Sleep(8 * time.Millisecond)
			}
			if before != crc32.ChecksumIEEE(view) {
				corrupt.Add(1)
			}
		}
		disk.BeforeCompletion.Store(&hook)
		defer disk.BeforeCompletion.Store(nil)
		// Keep real kwblk requests in flight while the buddy is reporting.
		cmd := "set -e; /run/kw-lower/pressure scatter 1 & p=$!; " +
			"dd if=/dev/urandom of=/data/mixed bs=64K count=32; cd /data; " +
			"sha256sum mixed >sum; sync; for i in 1 2 3; do cp mixed other; sync; cmp mixed other; done; " +
			"wait $p; sha256sum -c sum"
		if err = run(ctx, vm, cmd, "MEMORY_OK", "mixed: OK"); err != nil {
			return err
		}
		if err = s.command("while :; do dd if=/dev/zero of=$HOME/load bs=64K count=64 conv=fsync 2>/dev/null || break; done\n"); err != nil {
			return err
		}
		deadline := time.Now().Add(8 * time.Second)
		for vm.BlockStats().Views == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if vm.BlockStats().Views == 0 {
			return fmt.Errorf("no I/O view at shutdown")
		}
		fmt.Printf("STOP with I/O %+v\n", vm.BlockStats())
	}
	s.Close()
	fmt.Println("PASS", mode)
	err = shutdown(vm)
	stats := vm.BlockStats()
	fmt.Printf("IO %+v\n", stats)
	if mode == "mixed" {
		fmt.Println("DELAYED", held.Load(), "corrupt", corrupt.Load())
		if held.Load() == 0 || corrupt.Load() != 0 {
			return fmt.Errorf("delayed I/O check failed")
		}
	}
	if stats.InFlight != 0 || stats.Views != 0 {
		return fmt.Errorf("outstanding I/O")
	}
	return err
}

func controlled(ctx context.Context, vm *uk.VM, link *testLink, allow bool) error {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "TCP_OK") }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	cmd := "wget -T 4 -qO- http://10.0.2.2:" + port + "/"
	if !allow {
		if err := run(ctx, vm, "! "+cmd); err != nil {
			return err
		}
		if link.Stats().BlockedLoopback == 0 {
			return fmt.Errorf("no blocked loopback request")
		}
		return nil
	}
	if err := run(ctx, vm, cmd, "TCP_OK"); err != nil {
		return err
	}
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer u.Close()
	go func() {
		b := make([]byte, 128)
		n, a, err := u.ReadFrom(b)
		if err == nil {
			u.WriteTo(b[:n], a)
		}
	}()
	_, port, _ = net.SplitHostPort(u.LocalAddr().String())
	return run(ctx, vm, "echo UDP_OK | nc -u -w 2 10.0.2.2 "+port+"; true", "UDP_OK")
}

func findHostIPv6() string {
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
			if !ok || ipNet.IP == nil || ipNet.IP.To4() != nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			ln, lerr := net.Listen("tcp6", net.JoinHostPort(ip.String(), "0"))
			if lerr != nil {
				continue
			}
			_ = ln.Close()
			if ip[0]&0xe0 == 0x20 {
				return ip.String()
			}
			if ula == "" {
				ula = ip.String()
			}
		}
	}
	return ula
}

func controlledIPv6(ctx context.Context, vm *uk.VM, link *testLink, allow bool) error {
	wait := "for i in $(seq 1 60); do " +
		"if ip addr show dev eth0 | grep -q 'fd00:10:0:2:' && " +
		"! ip addr show dev eth0 | grep -q 'tentative' && " +
		"ip -6 route | grep -q '^default '; then ip addr show dev eth0; ip -6 route; exit 0; fi; " +
		"sleep 0.2; done; ip addr show dev eth0; ip -6 route; exit 1"
	if err := run(ctx, vm, wait, "fd00:10:0:2:"); err != nil {
		return err
	}
	if err := run(ctx, vm, "ping -6 -c 2 -W 2 fd00:10:0:2::2", "0% packet loss"); err != nil {
		return err
	}
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "TCP6_LOOP_OK") })}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); _ = ln.Close() }()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	loopCmd := "wget -T 4 -qO- 'http://[fd00:10:0:2::2]:" + port + "/'"

	if concrete := findHostIPv6(); concrete != "" {
		cLn, err := net.Listen("tcp6", net.JoinHostPort(concrete, "0"))
		if err != nil {
			return err
		}
		cSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "TCP6_CONCRETE_OK") })}
		go func() { _ = cSrv.Serve(cLn) }()
		defer func() { _ = cSrv.Close(); _ = cLn.Close() }()
		_, cPort, _ := net.SplitHostPort(cLn.Addr().String())
		fmt.Println("HOST IPV6 CONCRETE", concrete, cPort)
		if err := run(ctx, vm, "wget -T 5 -qO- 'http://["+concrete+"]:"+cPort+"/'", "TCP6_CONCRETE_OK"); err != nil {
			return err
		}
	}

	if !allow {
		if err := run(ctx, vm, "! "+loopCmd); err != nil {
			return err
		}
		if link.Stats().BlockedLoopback == 0 {
			return fmt.Errorf("no blocked IPv6 loopback request")
		}
		return nil
	}
	if err := run(ctx, vm, loopCmd, "TCP6_LOOP_OK"); err != nil {
		return err
	}
	if err := run(ctx, vm, "nslookup -type=AAAA host.unkernel.internal fd00:10:0:2::3", "fd00:10:0:2::2"); err != nil {
		return err
	}
	u, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		return err
	}
	defer u.Close()
	go func() {
		b := make([]byte, 128)
		n, a, err := u.ReadFrom(b)
		if err == nil {
			u.WriteTo(b[:n], a)
		}
	}()
	_, uPort, _ := net.SplitHostPort(u.LocalAddr().String())
	return run(ctx, vm, "echo UDP6_LOOP_OK | nc -u -w 2 fd00:10:0:2::2 "+uPort+"; true", "UDP6_LOOP_OK")
}

func internet(ctx context.Context, vm *uk.VM, s *shell, link *testLink) error {
	// Verify the host and the PTY independently against a fixed release file.
	domain, update, err := testnet.Alpine()
	if err != nil {
		return err
	}
	url := "https://" + domain + "/alpine/v3.24/releases/aarch64/alpine-minirootfs-3.24.4-aarch64.tar.gz.sha256"
	const sum = "b3c7bbbfec085149cec15ec8610a139fe393de0e90a386430f909fd30b3e6583"
	host := http.Client{Timeout: 15 * time.Second}
	res, err := host.Get(url)
	if err != nil {
		return fmt.Errorf("host HTTPS: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	actual := fmt.Sprintf("%x", sha256.Sum256(body))
	fmt.Println("HOST HTTPS", url, res.Status, actual)
	if err != nil || res.StatusCode != 200 || actual != sum {
		return fmt.Errorf("host response %v, SHA-256 %s: %v", res.Status, actual, err)
	}
	if err = run(ctx, vm, "timeout 10 nslookup -type=A "+domain+" 10.0.2.3", domain); err != nil {
		return err
	}
	if err = run(ctx, vm, "timeout 10 nc -w 5 "+domain+" 443 </dev/null"); err != nil {
		return err
	}
	download := "timeout 25 wget -T 12 -O /tmp/check " + url + " && sha256sum /tmp/check\n"
	if err = s.command(download, sum); err != nil {
		return err
	}
	apkCtx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	if err = run(apkCtx, vm, update, "packages available"); err != nil {
		return err
	}
	link.offline.Store(true)
	if err = s.command("echo off''line; wget -T 30 -O- "+url+"\n", "offline"); err != nil {
		return err
	}
	time.Sleep(time.Second)
	if err = s.command("\x03"); err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	if err = s.command("echo RC=$?; uname -m\n", "RC=130", "aarch64"); err != nil {
		return err
	}
	link.offline.Store(false)
	return s.command(download, sum)
}
