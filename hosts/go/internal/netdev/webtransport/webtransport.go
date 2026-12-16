// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package webtransport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	wt "github.com/quic-go/webtransport-go"
	"unkernel-transport/framing"

	"unkernel-host/internal/netdev"
)

// Options configures an HTTP/3 WebTransport L2 Ethernet bridge device.
type Options struct {
	// URL is the WebTransport endpoint, e.g. "https://172.20.1.1:4433/net".
	URL string
	// CertHash pins the SHA-256 digest of a self-signed server certificate (base64 or hex).
	CertHash string
	// Insecure disables TLS certificate verification when CertHash is empty.
	Insecure bool
	// MAC optionally overrides the guest Ethernet MAC address.
	MAC string
	// MaxDatagramPayload overrides the max QUIC datagram payload before opaque chunking (default 1180).
	MaxDatagramPayload int
	// DialTimeout bounds each WebTransport dial attempt (default 10s).
	DialTimeout time.Duration
	// IdleTimeout sets QUIC MaxIdleTimeout (default 30s).
	IdleTimeout time.Duration
	// ReconnectInitial is the initial backoff after disconnect (default 250ms).
	ReconnectInitial time.Duration
	// ReconnectMax is the max backoff between reconnect attempts (default 3s).
	ReconnectMax time.Duration
	// Log receives optional diagnostic messages.
	Log func(format string, args ...any)
}

// ParseCertHash decodes a 32-byte SHA-256 certificate digest from hex (with optional colons)
// or base64/base64url.
func ParseCertHash(s string) ([32]byte, error) {
	var out [32]byte
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return out, errors.New("empty certHash")
	}
	cleaned := strings.TrimPrefix(strings.TrimPrefix(trimmed, "sha256:"), "sha-256:")
	cleaned = strings.NewReplacer(":", "", " ", "", "-", "").Replace(cleaned)
	if len(cleaned) == 64 {
		if b, err := hex.DecodeString(cleaned); err == nil && len(b) == 32 {
			copy(out[:], b)
			return out, nil
		}
	}
	b64 := strings.NewReplacer("-", "+", "_", "/").Replace(trimmed)
	if pad := len(b64) % 4; pad != 0 {
		b64 += strings.Repeat("=", 4-pad)
	}
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("invalid SHA-256 certHash %q", s)
	}
	copy(out[:], b)
	return out, nil
}

// Stats exposes WebTransport bridge counters.
type Stats struct {
	Connected    bool
	Connects     uint64
	Disconnects  uint64
	TxFrames     uint64
	TxDropped    uint64
	RxFrames     uint64
}

// Device bridges kwnet L2 Ethernet frames over HTTP/3 WebTransport QUIC datagrams.
type Device struct {
	url      string
	tlsCfg   *tls.Config
	mac      [6]byte
	maxDgram int
	dialTO   time.Duration
	idleTO   time.Duration
	recInit  time.Duration
	recMax   time.Duration
	logFn    func(string, ...any)

	ctx       context.Context
	cancel    context.CancelFunc
	startOnce sync.Once
	closeOnce sync.Once
	wg        sync.WaitGroup

	deliverMu sync.RWMutex
	deliver   func([]byte)

	txCh chan []byte

	connected   atomic.Bool
	connects    atomic.Uint64
	disconnects atomic.Uint64
	txFrames    atomic.Uint64
	txDropped   atomic.Uint64
	rxFrames    atomic.Uint64
}

// New constructs a WebTransport L2 bridge NetDevice.
func New(opts Options) (*Device, error) {
	if strings.TrimSpace(opts.URL) == "" {
		return nil, errors.New("webtransport: URL is required")
	}
	mac, err := netdev.ParseMAC(opts.MAC)
	if err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		NextProtos: []string{"h3"},
	}
	if opts.CertHash != "" {
		wantHash, err := ParseCertHash(opts.CertHash)
		if err != nil {
			return nil, fmt.Errorf("webtransport: %w", err)
		}
		// Self-signed short-lived WebTransport certs are verified via SHA-256 pin.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("webtransport: server presented no certificate")
			}
			got := sha256.Sum256(rawCerts[0])
			if got != wantHash {
				return fmt.Errorf("webtransport: certificate SHA-256 mismatch: got %x want %x", got, wantHash)
			}
			return nil
		}
	} else if opts.Insecure {
		tlsCfg.InsecureSkipVerify = true
	}

	maxDgram := opts.MaxDatagramPayload
	if maxDgram < framing.ChunkHdrLen+64 {
		maxDgram = framing.DefaultMaxDatagramPayload
	}
	dialTO := opts.DialTimeout
	if dialTO <= 0 {
		dialTO = 10 * time.Second
	}
	idleTO := opts.IdleTimeout
	if idleTO <= 0 {
		idleTO = 30 * time.Second
	}
	recInit := opts.ReconnectInitial
	if recInit <= 0 {
		recInit = 250 * time.Millisecond
	}
	recMax := opts.ReconnectMax
	if recMax <= 0 {
		recMax = 3 * time.Second
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Device{
		url:      opts.URL,
		tlsCfg:   tlsCfg,
		mac:      mac,
		maxDgram: maxDgram,
		dialTO:   dialTO,
		idleTO:   idleTO,
		recInit:  recInit,
		recMax:   recMax,
		logFn:    opts.Log,
		ctx:      ctx,
		cancel:   cancel,
		txCh:     make(chan []byte, 256),
	}, nil
}

func (d *Device) MAC() [6]byte  { return d.mac }
func (d *Device) InitCaps() int64 { return 0 } // server/ normalizes kwnet offloads on ingress

// Attach binds the guest frame delivery callback and starts the WebTransport session loop.
func (d *Device) Attach(deliver func(frame []byte)) {
	d.deliverMu.Lock()
	d.deliver = deliver
	d.deliverMu.Unlock()

	d.startOnce.Do(func() {
		d.wg.Add(1)
		go d.runLoop()
	})
}

// Send enqueues a guest L2 frame for transmission without blocking CPU 0.
func (d *Device) Send(frame []byte) {
	if len(frame) < 14 {
		return
	}
	select {
	case d.txCh <- frame:
	default:
		d.txDropped.Add(1)
	}
}

// Stats returns connection and frame counters.
func (d *Device) Stats() Stats {
	return Stats{
		Connected:   d.connected.Load(),
		Connects:    d.connects.Load(),
		Disconnects: d.disconnects.Load(),
		TxFrames:    d.txFrames.Load(),
		TxDropped:   d.txDropped.Load(),
		RxFrames:    d.rxFrames.Load(),
	}
}

// Close cancels the session loop, closes any active QUIC/WebTransport transport,
// and waits for all goroutines to exit cleanly.
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		d.cancel()
	})
	d.wg.Wait()
	return nil
}

func (d *Device) logf(format string, args ...any) {
	if d.logFn != nil {
		d.logFn(format, args...)
	}
}

func (d *Device) runLoop() {
	defer d.wg.Done()
	backoff := d.recInit

	for {
		if d.ctx.Err() != nil {
			return
		}

		connected := d.runOnce()
		if d.ctx.Err() != nil {
			return
		}
		if connected {
			backoff = d.recInit
		}

		t := time.NewTimer(backoff)
		select {
		case <-d.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		backoff *= 2
		if backoff > d.recMax {
			backoff = d.recMax
		}
	}
}

func (d *Device) runOnce() bool {
	var ownedUDP *net.UDPConn
	var ownedTransport *quic.Transport
	var ownedConn *quic.Conn

	cleanupTransport := func() {
		if ownedConn != nil {
			_ = ownedConn.CloseWithError(0, "closed")
		}
		if ownedTransport != nil {
			_ = ownedTransport.Close()
		}
		if ownedUDP != nil {
			_ = ownedUDP.Close()
		}
	}
	defer cleanupTransport()

	keepAlive := d.idleTO / 3
	if keepAlive < time.Second {
		keepAlive = time.Second
	}
	if keepAlive > 10*time.Second {
		keepAlive = 10 * time.Second
	}

	dialer := &wt.Transport{
		TLSClientConfig: d.tlsCfg.Clone(),
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
			MaxIdleTimeout:                   d.idleTO,
			KeepAlivePeriod:                  keepAlive,
		},
		DialAddr: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			raddr, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				return nil, err
			}
			network := "udp4"
			if raddr.IP != nil && raddr.IP.To4() == nil {
				network = "udp6"
			}
			udpConn, err := net.ListenUDP(network, nil)
			if err != nil {
				return nil, err
			}
			tr := &quic.Transport{Conn: udpConn}
			qconn, err := tr.DialEarly(ctx, raddr, tlsCfg, cfg)
			if err != nil {
				_ = tr.Close()
				_ = udpConn.Close()
				return nil, err
			}
			ownedUDP = udpConn
			ownedTransport = tr
			ownedConn = qconn
			return qconn, nil
		},
	}
	defer dialer.Close()

	dialCtx, cancelDial := context.WithTimeout(d.ctx, d.dialTO)
	_, sess, err := dialer.Dial(dialCtx, d.url, http.Header{})
	cancelDial()
	if err != nil {
		if d.ctx.Err() == nil {
			d.logf("[wt] dial %s failed: %v", d.url, err)
		}
		return false
	}
	// Note: do NOT close rsp.Body — in webtransport-go it is the CONNECT request stream
	// that keeps the WebTransport session alive until sess.CloseWithError().

	d.connected.Store(true)
	d.connects.Add(1)
	defer func() {
		d.connected.Store(false)
		d.disconnects.Add(1)
		_ = sess.CloseWithError(0, "closed")
	}()

	sessCtx, cancelSess := context.WithCancel(d.ctx)
	defer cancelSess()

	// Sender goroutine: read L2 frames from bounded txCh, split into datagrams, send.
	var sessWG sync.WaitGroup
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		for {
			select {
			case <-sessCtx.Done():
				return
			case frame := <-d.txCh:
				dgrams := framing.Split(frame, d.maxDgram)
				if len(dgrams) == 0 {
					d.txDropped.Add(1)
					continue
				}
				ok := true
				for _, dg := range dgrams {
					if err := sess.SendDatagram(dg); err != nil {
						d.txDropped.Add(1)
						ok = false
						break
					}
				}
				if ok {
					d.txFrames.Add(1)
				}
			}
		}
	}()

	// Receiver loop: read QUIC datagrams, reassemble via transport/framing, deliver to kwnet.
	reasm := framing.NewReassembler()
	for {
		dg, err := sess.ReceiveDatagram(sessCtx)
		if err != nil {
			if d.ctx.Err() == nil {
				d.logf("[wt] receive ended: %v", err)
			}
			break
		}
		frame := reasm.Feed(dg)
		if len(frame) < 14 {
			continue
		}
		d.rxFrames.Add(1)
		d.deliverMu.RLock()
		fn := d.deliver
		d.deliverMu.RUnlock()
		if fn != nil {
			fn(frame)
		}
	}

	cancelSess()
	_ = sess.CloseWithError(0, "session ended")
	sessWG.Wait()
	return true
}
