// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"go.uber.org/goleak"
	"unkernel-host/internal/netdev/webtransport"
)

type wtServerInfo struct {
	URL         string `json:"url"`
	CertHash    string `json:"certHash"`
	CertHashHex string `json:"certHashHex"`
	TAP         string `json:"tap"`
	IP          string `json:"ip"`
	IP6         string `json:"ip6"`
	MTU         int    `json:"mtu"`
}

func buildLinuxNetServer(t *testing.T) string {
	t.Helper()
	serverDir, err := findArtifact("server")
	if err != nil {
		t.Fatalf("locate server dir: %v", err)
	}
	repoRoot := filepath.Dir(serverDir)
	outBin := filepath.Join(repoRoot, "vendor", "build", "unkernel-net-server")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", outBin, ".")
	cmd.Dir = serverDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goruntime.GOARCH, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cross-build unkernel-net-server failed: %v\n%s", err, string(out))
	}
	return outBin
}

func toWSLPath(winPath string) string {
	abs, err := filepath.Abs(winPath)
	if err == nil {
		winPath = abs
	}
	vol := filepath.VolumeName(winPath)
	rest := strings.TrimPrefix(winPath, vol)
	drive := strings.ToLower(strings.TrimSuffix(vol, ":"))
	return "/mnt/" + drive + filepath.ToSlash(rest)
}

type wslNetServer struct {
	cmd      *exec.Cmd
	info     wtServerInfo
	tap      string
	port     int
	stopOnce sync.Once
	stopFn   func()
}

func (s *wslNetServer) Stop() {
	s.stopOnce.Do(func() {
		if s.stopFn != nil {
			s.stopFn()
		}
	})
}

func decodeWSLOutput(raw []byte) string {
	var s string
	if bytes.IndexByte(raw, 0) >= 0 && len(raw) >= 2 {
		u16 := make([]uint16, len(raw)/2)
		for i := range u16 {
			u16[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
		}
		s = string(utf16.Decode(u16))
	} else {
		s = string(raw)
	}
	return strings.TrimPrefix(s, "\uFEFF")
}

func detectWSL2Distro() string {
	if d := os.Getenv("WSL_DISTRO"); d != "" {
		return d
	}
	cmd := exec.Command("wsl", "-l", "-v")
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	raw, err := cmd.Output()
	if err != nil {
		return ""
	}
	lines := strings.Split(decodeWSLOutput(raw), "\n")
	if len(lines) < 2 {
		return ""
	}
	re := regexp.MustCompile(`^\s*(\*)?\s*(.+?)\s+(\S+)\s+([12])\s*$`)
	type cand struct {
		name      string
		isDefault bool
		running   bool
	}
	var cands []cand
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		m := re.FindStringSubmatch(line)
		if m == nil || m[4] != "2" {
			continue
		}
		name := strings.TrimSpace(m[2])
		low := strings.ToLower(name)
		if strings.HasPrefix(low, "docker-desktop") || strings.HasPrefix(low, "rancher-desktop") || strings.HasPrefix(low, "podman-machine") {
			continue
		}
		cands = append(cands, cand{
			name:      name,
			isDefault: m[1] == "*",
			running:   strings.EqualFold(m[3], "running"),
		})
	}
	for _, c := range cands {
		if c.isDefault {
			return c.name
		}
	}
	for _, c := range cands {
		if c.running {
			return c.name
		}
	}
	if len(cands) > 0 {
		return cands[0].name
	}
	return ""
}

func wslRootCmd(distro string, args ...string) *exec.Cmd {
	full := make([]string, 0, len(args)+5)
	full = append(full, "-d", distro, "-u", "root", "--")
	full = append(full, args...)
	return exec.Command("wsl", full...)
}

func startWSLNetServer(t *testing.T, serverBin string, tap string, listenPort int, ipv4CIDR, ipv6CIDR string, httpPort int) *wslNetServer {
	t.Helper()
	isWin := goruntime.GOOS == "windows"
	binPath := serverBin
	if isWin {
		binPath = toWSLPath(serverBin)
	}

	var runRootBash func(cmdStr string) *exec.Cmd
	var startRootBashScript func() *exec.Cmd
	if isWin {
		distro := detectWSL2Distro()
		if distro == "" {
			t.Skip("no WSL2 distro found; set WSL_DISTRO to override")
		}
		runRootBash = func(cmdStr string) *exec.Cmd {
			return wslRootCmd(distro, "bash", "-c", cmdStr)
		}
		startRootBashScript = func() *exec.Cmd {
			return wslRootCmd(distro, "bash", "-s")
		}
	} else if goruntime.GOOS == "darwin" {
		container := os.Getenv("UK_TAP_CONTAINER")
		if container == "" {
			t.Skip("run node native/build.mjs test-go for the Linux TAP container")
		}
		binPath = "/artifacts/unkernel-net-server -public-host 127.0.0.1"
		runRootBash = func(script string) *exec.Cmd {
			return exec.Command("docker", "exec", container, "bash", "-c", script)
		}
		startRootBashScript = func() *exec.Cmd {
			return exec.Command("docker", "exec", "-i", container, "bash", "-s")
		}
	} else {
		useSudo := os.Geteuid() != 0
		if useSudo {
			if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
				t.Skip("WebTransport TAP bridge test on Linux requires root or passwordless sudo")
			}
		}
		runRootBash = func(cmdStr string) *exec.Cmd {
			if useSudo {
				return exec.Command("sudo", "-n", "bash", "-c", cmdStr)
			}
			return exec.Command("bash", "-c", cmdStr)
		}
		startRootBashScript = func() *exec.Cmd {
			if useSudo {
				return exec.Command("sudo", "-n", "bash", "-s")
			}
			return exec.Command("bash", "-s")
		}
	}
	stateFile := fmt.Sprintf("/tmp/uk-g2a-%s.json", tap)
	logFile := fmt.Sprintf("/tmp/uk-g2a-%s.log", tap)
	certDir := fmt.Sprintf("/tmp/uk-g2a-%s-cert", tap)
	pidFile := fmt.Sprintf("/tmp/uk-g2a-%s.pids", tap)
	ip4Host := strings.Split(ipv4CIDR, "/")[0]
	tapPat := "[" + tap[:1] + "]" + tap[1:]

	// Cleanup stale instances for this tap first.
	_ = runRootBash(fmt.Sprintf("if [ -f %s ]; then kill -9 $(cat %s) 2>/dev/null || true; rm -f %s; fi; pkill -9 -f '%s' 2>/dev/null || true; ip link del %s 2>/dev/null || true", pidFile, pidFile, pidFile, tapPat, tap)).Run()

	script := fmt.Sprintf(`
set -e
rm -f %s %s %s
%s -listen :%d -tap %s -ip '%s' -ip6 '%s' -state-file %s -cert-dir %s >%s 2>&1 &
WT_PID=$!
HTTP_PID=""
echo "$WT_PID" > %s
trap 'kill $WT_PID $HTTP_PID 2>/dev/null || true; ip link del %s 2>/dev/null || true; rm -f %s' EXIT
for i in $(seq 1 50); do [ -s %s ] && break; sleep 0.1; done
if [ ! -s %s ]; then
  echo "SERVER_FAILED"
  cat %s || true
  exit 1
fi
`, stateFile, logFile, pidFile, binPath, listenPort, tap, ipv4CIDR, ipv6CIDR, stateFile, certDir, logFile, pidFile, tap, pidFile, stateFile, stateFile, logFile)

	if httpPort > 0 {
		script += fmt.Sprintf(`
python3 - <<'PY' >/dev/null 2>&1 &
import http.server
import socketserver
# HTTPServer does a reverse DNS lookup on the private TAP address before
# listening. This local traffic test must also work with DNS offline.
class Server(socketserver.TCPServer):
    allow_reuse_address = True
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/big':
            body = b'A' * 65536
        else:
            body = b'G2A_WEBTRANSPORT_OK'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
Server(('%s', %d), H).serve_forever()
PY
HTTP_PID=$!
echo "$WT_PID $HTTP_PID" > %s
`, ip4Host, httpPort, pidFile)
	}
	script += fmt.Sprintf("cat %s\necho READY_WT\nwait $WT_PID\n", stateFile)

	cmd := startRootBashScript()
	cmd.Stdin = strings.NewReader(script)

	var outMu sync.Mutex
	var outBuf bytes.Buffer
	readyCh := make(chan struct{}, 1)

	pw := &funcWriter{fn: func(p []byte) (int, error) {
		outMu.Lock()
		outBuf.Write(p)
		ready := strings.Contains(outBuf.String(), "READY_WT")
		outMu.Unlock()
		if ready {
			select {
			case readyCh <- struct{}{}:
			default:
			}
		}
		return len(p), nil
	}}
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		t.Fatalf("start unkernel-net-server: %v", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	srv := &wslNetServer{cmd: cmd, tap: tap, port: httpPort}
	srv.stopFn = func() {
		_ = runRootBash(fmt.Sprintf("if [ -f %s ]; then kill -TERM $(cat %s) 2>/dev/null || true; fi", pidFile, pidFile)).Run()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-waitDone:
		case <-time.After(3 * time.Second):
			_ = runRootBash(fmt.Sprintf("if [ -f %s ]; then kill -9 $(cat %s) 2>/dev/null || true; fi; pkill -9 -f '%s' 2>/dev/null || true", pidFile, pidFile, tapPat)).Run()
			<-waitDone
		}
		_ = runRootBash(fmt.Sprintf("rm -f %s; ip link del %s 2>/dev/null || true", pidFile, tap)).Run()
	}
	t.Cleanup(srv.Stop)

	select {
	case <-readyCh:
	case err := <-waitDone:
		outMu.Lock()
		txt := outBuf.String()
		outMu.Unlock()
		t.Fatalf("WSL2 unkernel-net-server exited early (%v):\n%s", err, txt)
	case <-time.After(15 * time.Second):
		outMu.Lock()
		txt := outBuf.String()
		outMu.Unlock()
		t.Fatalf("timed out waiting for WSL2 unkernel-net-server:\n%s", txt)
	}

	outMu.Lock()
	raw := outBuf.String()
	outMu.Unlock()
	m := regexp.MustCompile(`\{[\s\S]*?\}`).FindString(raw)
	if m == "" {
		t.Fatalf("failed to parse server JSON:\n%s", raw)
	}
	if err := json.Unmarshal([]byte(m), &srv.info); err != nil {
		t.Fatalf("unmarshal server JSON: %v\n%s", err, m)
	}
	return srv
}

type funcWriter struct {
	fn func([]byte) (int, error)
}

func (f *funcWriter) Write(p []byte) (int, error) { return f.fn(p) }

func TestG2a_WebTransportWSL2BridgeFullTraffic(t *testing.T) {
	defer goleak.VerifyNone(t)

	serverBin := buildLinuxNetServer(t)
	srv := startWSLNetServer(t, serverBin, "kwtap10", 14434, "10.20.0.1/24", "fd00:10:20::1/64", 18090)
	defer srv.Stop()

	wtDev, err := webtransport.New(WebTransportConfig{
		URL:      srv.info.URL,
		CertHash: srv.info.CertHash,
	})
	if err != nil {
		t.Fatalf("webtransport.New: %v", err)
	}

	vm, err := Start(context.Background(), Config{
		Distro:         "alpine",
		MemoryMiB:      512,
		ForceHighArena: true,
		NetDevice:      wtDev,
	})
	if err != nil {
		t.Fatalf("Start Alpine with WebTransport: %v", err)
	}
	defer func() {
		_ = vm.Close()
		time.Sleep(100 * time.Millisecond)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Wait until WebTransport session connects.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && !wtDev.Stats().Connected {
		time.Sleep(50 * time.Millisecond)
	}
	if !wtDev.Stats().Connected {
		t.Fatalf("WebTransport failed to connect to %s", srv.info.URL)
	}

	// Configure IPv4 + IPv6 on eth0, test ICMPv4, large-packet chunking (1450B payload > 1180B maxDgram),
	// TCP HTTP small + 64 KiB payload, and IPv6 ICMPv6 ping6!
	script := strings.Join([]string{
		"set -e",
		"ip addr flush dev eth0",
		"ip addr add 10.20.0.11/24 dev eth0",
		"ip -6 addr add fd00:10:20::11/64 dev eth0",
		"ip link set eth0 up",
		"echo '=== ICMPV4 ==='",
		"ping -c 2 -W 3 10.20.0.1",
		"echo '=== LARGE_CHUNK_PING ==='",
		"ping -c 2 -s 1450 -W 3 10.20.0.1",
		"echo '=== HTTP_SMALL ==='",
		"wget -qO- http://10.20.0.1:18090/ok",
		"echo ''",
		"echo '=== HTTP_BIG ==='",
		"BIG_LEN=$(wget -qO- http://10.20.0.1:18090/big | wc -c)",
		"echo BIG_LEN=$BIG_LEN",
		"echo '=== ICMPV6 ==='",
		"ping -6 -c 2 -W 3 fd00:10:20::1 || ping6 -c 2 -W 3 fd00:10:20::1",
	}, "\n")

	res, err := vm.Exec(ctx, "sh", []string{"-c", script}, ExecOptions{User: "root"})
	if err != nil {
		t.Fatalf("Exec failed: %v\nstdout:\n%s\nstderr:\n%s", err, string(res.Stdout), string(res.Stderr))
	}
	out := string(res.Stdout)
	if res.ExitCode != 0 {
		t.Fatalf("WebTransport traffic script exited %d:\nstdout:\n%s\nstderr:\n%s", res.ExitCode, out, string(res.Stderr))
	}
	if !strings.Contains(out, "G2A_WEBTRANSPORT_OK") {
		t.Fatalf("missing HTTP small response:\n%s", out)
	}
	if !strings.Contains(out, "BIG_LEN=65536") {
		t.Fatalf("missing 65536-byte HTTP response:\n%s", out)
	}
	t.Logf("WebTransport stats: %+v, NetStats: %+v", wtDev.Stats(), vm.NetStats())

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelShut()
	if _, err := vm.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestG2a_WebTransportDisconnectReconnectZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)

	serverBin := buildLinuxNetServer(t)

	// Start server #1 on port 14435
	srv1 := startWSLNetServer(t, serverBin, "kwtap11", 14435, "10.21.0.1/24", "", 0)
	defer srv1.Stop()

	initial, maxBackoff := 100*time.Millisecond, 300*time.Millisecond
	if goruntime.GOOS == "darwin" {
		// A datagram forwarded while docker exec is still restarting the
		// listener can leave OrbStack's UDP forwarding stuck on a closed port.
		initial, maxBackoff = 2*time.Second, 2*time.Second
	}
	wtDev, err := webtransport.New(WebTransportConfig{
		URL:              srv1.info.URL,
		CertHash:         srv1.info.CertHash,
		IdleTimeout:      3 * time.Second,
		Log:              t.Logf,
		ReconnectInitial: initial,
		ReconnectMax:     maxBackoff,
	})
	if err != nil {
		t.Fatalf("webtransport.New: %v", err)
	}
	defer wtDev.Close()
	wtDev.Attach(func([]byte) {})

	waitUntil := func(cond func() bool, timeout time.Duration, desc string) {
		t.Helper()
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			if cond() {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s (stats=%+v)", desc, wtDev.Stats())
	}

	waitUntil(func() bool { return wtDev.Stats().Connected && wtDev.Stats().Connects == 1 }, 10*time.Second, "initial connect")

	// Stop server #1 to simulate server disconnect!
	srv1.Stop()

	waitUntil(func() bool { return wtDev.Stats().Disconnects >= 1 }, 10*time.Second, "disconnect detection")

	// Restart server #2 on same port & cert dir so certHash matches -> client auto-reconnects!
	srv2 := startWSLNetServer(t, serverBin, "kwtap11", 14435, "10.21.0.1/24", "", 0)
	defer srv2.Stop()

	waitUntil(func() bool { return wtDev.Stats().Connected && wtDev.Stats().Connects >= 2 }, 15*time.Second, "automatic reconnect")

	// Close device and server, then verify ZERO goroutines leaked (via defer goleak.VerifyNone)!
	if err := wtDev.Close(); err != nil {
		t.Fatalf("wtDev.Close: %v", err)
	}
	srv2.Stop()
	time.Sleep(150 * time.Millisecond)
}
