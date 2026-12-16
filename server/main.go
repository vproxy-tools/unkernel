// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

type serverState struct {
	URL         string `json:"url"`
	CertHash    string `json:"certHash"`
	CertHashHex string `json:"certHashHex"`
	TAP         string `json:"tap"`
	IP          string `json:"ip"`
	IP6         string `json:"ip6,omitempty"`
	MTU         int    `json:"mtu"`
}

func isWSL() bool {
	b, err := os.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	s := strings.ToLower(string(b))
	return strings.Contains(s, "microsoft") || strings.Contains(s, "wsl")
}

func primaryIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(iface.Name, "docker") || strings.HasPrefix(iface.Name, "br-") || strings.HasPrefix(iface.Name, "kwtap") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func formatFrameSummary(dir string, frame []byte) string {
	if len(frame) < 14 {
		return fmt.Sprintf("%s short(%dB)", dir, len(frame))
	}
	dst := net.HardwareAddr(frame[0:6])
	src := net.HardwareAddr(frame[6:12])
	ethType := binary.BigEndian.Uint16(frame[12:14])
	switch ethType {
	case ethTypeARP:
		if len(frame) >= 42 {
			op := binary.BigEndian.Uint16(frame[20:22])
			sip := net.IP(frame[28:32])
			tip := net.IP(frame[38:42])
			return fmt.Sprintf("%s ARP op=%d %s -> %s (%s -> %s) %dB", dir, op, sip, tip, src, dst, len(frame))
		}
		return fmt.Sprintf("%s ARP %dB", dir, len(frame))
	case ethTypeIPv4:
		if len(frame) >= 34 {
			proto := frame[23]
			sip := net.IP(frame[26:30])
			tip := net.IP(frame[30:34])
			return fmt.Sprintf("%s IPv4 proto=%d %s -> %s %dB", dir, proto, sip, tip, len(frame))
		}
		return fmt.Sprintf("%s IPv4 %dB", dir, len(frame))
	case ethTypeIPv6:
		if len(frame) >= 54 {
			next := frame[20]
			sip := net.IP(frame[22:38])
			tip := net.IP(frame[38:54])
			return fmt.Sprintf("%s IPv6 next=%d %s -> %s %dB", dir, next, sip, tip, len(frame))
		}
		return fmt.Sprintf("%s IPv6 %dB", dir, len(frame))
	default:
		return fmt.Sprintf("%s eth=0x%04x %s -> %s %dB", dir, ethType, src, dst, len(frame))
	}
}

type serverHub struct {
	bridge   *l2Bridge
	tap      *tapDevice
	tapPort  *bridgePort
	tapMTU   int
	maxDgram int
	verbose  bool

	tapWriteMu sync.Mutex
}

func newServerHub(bridge *l2Bridge, tap *tapDevice, tapMTU int, maxDgram int, verbose bool) *serverHub {
	h := &serverHub{
		bridge:   bridge,
		tap:      tap,
		tapMTU:   tapMTU,
		maxDgram: maxDgram,
		verbose:  verbose,
	}
	h.tapPort = bridge.addPort(tap.Name(), h.writeTAP)
	return h
}

func (h *serverHub) writeTAP(frame []byte) {
	h.tapWriteMu.Lock()
	defer h.tapWriteMu.Unlock()
	if _, err := h.tap.Write(frame); err != nil && !errors.Is(err, os.ErrClosed) {
		log.Printf("[tap] write (%dB) error: %v", len(frame), err)
	}
}

func (h *serverHub) runTAPReader(ctx context.Context) {
	buf := make([]byte, 65536)
	for {
		n, err := h.tap.Read(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
				return
			}
			log.Printf("[tap] read error: %v", err)
			return
		}
		if n < 14 {
			continue
		}
		frame := append([]byte(nil), buf[:n]...)
		h.bridge.Forward(h.tapPort, frame)
	}
}

func (h *serverHub) serveSession(ctx context.Context, sess *webtransport.Session) {
	remote := sess.RemoteAddr().String()
	var rxFrames, txFrames, txDrops atomic.Uint64
	var oversizeWarned atomic.Bool

	port := h.bridge.addPort("wt:"+remote, func(frame []byte) {
		dgrams := splitForDatagrams(frame, h.maxDgram)
		if len(dgrams) == 0 {
			txDrops.Add(1)
			return
		}
		for _, dg := range dgrams {
			if err := sess.SendDatagram(dg); err != nil {
				drops := txDrops.Add(1)
				if strings.Contains(strings.ToLower(err.Error()), "too large") && oversizeWarned.CompareAndSwap(false, true) {
					log.Printf("[wt] %s datagram too large (%dB): %v (try lowering -max-dgram)", remote, len(dg), err)
				} else if h.verbose || drops <= 3 {
					log.Printf("[wt] %s SendDatagram (%dB) error: %v", remote, len(dg), err)
				}
				return
			}
		}
		txFrames.Add(1)
	})
	defer func() {
		h.bridge.removePort(port.id)
		log.Printf("[wt] port #%d (%s) closed [rx=%d tx=%d drops=%d]",
			port.id, remote, rxFrames.Load(), txFrames.Load(), txDrops.Load())
	}()

	reasm := newDatagramReassembler()
	for {
		dgram, err := sess.ReceiveDatagram(ctx)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				log.Printf("[wt] port #%d (%s) ReceiveDatagram ended: %v", port.id, remote, err)
			}
			return
		}
		frame := reasm.Feed(dgram)
		if len(frame) < 14 {
			continue
		}
		// Normalize kwnet hardware offloads (NETIF_F_HW_CSUM + NETIF_F_TSO) once
		// on ingress so both TAP and peer browser ports receive standard valid L2 frames.
		for _, out := range prepareKwnetFrames(frame, h.tapMTU) {
			h.bridge.Forward(port, out)
		}
		rxFrames.Add(1)
	}
}

func defaultCertDir() string {
	for _, dir := range []string{"vendor/build", "../vendor/build"} {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return filepath.Join(dir, "wt-cert")
		}
	}
	return ".cert"
}

func defaultStateFile() string {
	for _, dir := range []string{"vendor/build", "../vendor/build"} {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return filepath.Join(dir, "wt-server.json")
		}
	}
	return "wt-server.json"
}

func main() {
	listenAddr := flag.String("listen", ":4433", "UDP listen address for QUIC HTTP/3 WebTransport")
	path := flag.String("path", "/net", "WebTransport endpoint path")
	tapName := flag.String("tap", "kwtap0", "Linux TAP interface name")
	tapIP := flag.String("ip", "10.10.0.1/24", "IPv4 CIDR assigned to the TAP interface (empty to skip)")
	tapIP6 := flag.String("ip6", "fd00:10:10::1/64", "IPv6 CIDR assigned to the TAP interface (empty to leave link-local only)")
	tapMTU := flag.Int("mtu", 1500, "TAP interface MTU")
	macTTL := flag.Duration("mac-ttl", 10*time.Minute, "L2 bridge MAC address learning table expiry duration (e.g. 10m, 300s)")
	maxDgram := flag.Int("max-dgram", defaultMaxDatagramPayload, "Max QUIC datagram payload bytes before opaque chunking")
	certDir := flag.String("cert-dir", defaultCertDir(), "Directory to store/reuse the temporary ECDSA self-signed certificate")
	publicHost := flag.String("public-host", "", "Host/IP advertised in state file and URLs (auto-detected if empty)")
	extraSANs := flag.String("san", "", "Comma-separated extra SAN hostnames or IPs for the self-signed certificate")
	stateFile := flag.String("state-file", defaultStateFile(), "JSON file to write active URL and certHash for Vite dev server (empty to disable)")
	verbose := flag.Bool("verbose", false, "Log every forwarded L2 frame summary and MAC learning events")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1. Open and configure TAP interface.
	tap, err := openTAP(*tapName, *tapIP, *tapIP6, *tapMTU)
	if err != nil {
		log.Fatalf("[tap] %v", err)
	}
	defer tap.Close()
	log.Printf("[tap] interface %s up (ip=%s ip6=%s mtu=%d)", tap.Name(), *tapIP, *tapIP6, *tapMTU)

	// 2. Determine advertised host and generate temporary ECDSA self-signed cert (<= 14 days).
	host := *publicHost
	if host == "" {
		if isWSL() {
			host = primaryIPv4()
		} else {
			host = "127.0.0.1"
		}
	}
	var sans []string
	if host != "" {
		sans = append(sans, host)
	}
	if *extraSANs != "" {
		for _, s := range strings.Split(*extraSANs, ",") {
			if s = strings.TrimSpace(s); s != "" {
				sans = append(sans, s)
			}
		}
	}
	cert, err := loadOrGenerateCert(*certDir, sans)
	if err != nil {
		log.Fatalf("[cert] %v", err)
	}
	log.Printf("[cert] temporary ECDSA self-signed cert valid until %s", cert.NotAfter.Format(time.RFC3339))
	log.Printf("[cert] SHA-256 (base64): %s", cert.HashB64)
	log.Printf("[cert] SHA-256 (hex):    %s", cert.HashHex)

	// 3. Start L2 learning bridge + TAP reader + periodic MAC table pruning.
	bridge := newL2Bridge(*macTTL, *verbose)
	hub := newServerHub(bridge, tap, *tapMTU, *maxDgram, *verbose)
	go hub.runTAPReader(ctx)
	go func() {
		interval := *macTTL / 2
		if interval < time.Second {
			interval = time.Second
		}
		if interval > time.Minute {
			interval = time.Minute
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if pruned := bridge.PruneExpired(); pruned > 0 && *verbose {
					log.Printf("[bridge] pruned %d expired MAC entries", pruned)
				}
			}
		}
	}()
	log.Printf("[bridge] L2 learning bridge ready (mac-ttl=%s)", *macTTL)

	// 4. Configure QUIC HTTP/3 WebTransport server with unreliable datagrams enabled.
	mux := http.NewServeMux()
	wtServer := &webtransport.Server{
		CheckOrigin: func(r *http.Request) bool { return true },
		H3: &http3.Server{
			Addr:            *listenAddr,
			Handler:         mux,
			EnableDatagrams: true,
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{cert.TLSCert},
				NextProtos:   []string{"h3"},
			},
			QUICConfig: &quic.Config{
				EnableDatagrams:                  true,
				EnableStreamResetPartialDelivery: true,
				MaxIdleTimeout:                   60 * time.Second,
				KeepAlivePeriod:                  15 * time.Second,
				MaxIncomingStreams:               100,
				MaxIncomingUniStreams:            100,
			},
		},
	}

	endpoint := *path
	if !strings.HasPrefix(endpoint, "/") {
		endpoint = "/" + endpoint
	}
	mux.HandleFunc(endpoint, func(w http.ResponseWriter, r *http.Request) {
		sess, err := wtServer.Upgrade(w, r)
		if err != nil {
			log.Printf("[wt] upgrade failed from %s: %v", r.RemoteAddr, err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		hub.serveSession(ctx, sess)
	})

	_, port, err := net.SplitHostPort(*listenAddr)
	if err != nil {
		port = strings.TrimPrefix(*listenAddr, ":")
	}
	wtURL := fmt.Sprintf("https://%s:%s%s", host, port, endpoint)

	if *stateFile != "" {
		st := serverState{
			URL:         wtURL,
			CertHash:    cert.HashB64,
			CertHashHex: cert.HashHex,
			TAP:         tap.Name(),
			IP:          *tapIP,
			IP6:         *tapIP6,
			MTU:         *tapMTU,
		}
		if data, err := json.MarshalIndent(st, "", "  "); err == nil {
			_ = os.MkdirAll(filepath.Dir(*stateFile), 0o755)
			if err := os.WriteFile(*stateFile, append(data, '\n'), 0o644); err != nil {
				log.Printf("[state] warning: write %s: %v", *stateFile, err)
			} else {
				log.Printf("[state] wrote %s", *stateFile)
			}
		}
	}

	log.Printf("[wt] HTTP/3 WebTransport server listening on UDP %s", *listenAddr)
	log.Printf("[wt] endpoint: %s", wtURL)
	log.Printf("[wt] browser URL override: ?wt=%s&wthash=%s", url.QueryEscape(wtURL), url.QueryEscape(cert.HashB64))

	errCh := make(chan error, 1)
	go func() {
		errCh <- wtServer.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		log.Printf("[wt] shutting down...")
		_ = wtServer.Close()
	case err := <-errCh:
		if err != nil && ctx.Err() == nil {
			log.Fatalf("[wt] server error: %v", err)
		}
	}
}
