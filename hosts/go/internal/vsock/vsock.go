// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package vsock

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"unkernel-host/internal/abi"
	"unkernel-host/internal/runtime"
)

const (
	HostCID    uint64 = 2
	GuestCID   uint64 = 3
	HeaderSize        = 44

	TypeStream uint16 = 1

	OpRequest       uint16 = 1
	OpResponse      uint16 = 2
	OpRst           uint16 = 3
	OpShutdown      uint16 = 4
	OpRW            uint16 = 5
	OpCreditUpdate  uint16 = 6
	OpCreditRequest uint16 = 7

	ShutdownRcv  uint32 = 1
	ShutdownSend uint32 = 2

	defaultBufAlloc   uint32 = 256 * 1024
	defaultRxMax      uint32 = 65536
	firstHostPort     uint32 = 49152
	listenerBacklog          = 128
	creditRetryPeriod        = 250 * time.Millisecond
)

var (
	ErrConnRefused = errors.New("vsock: connection refused")
	ErrConnReset   = errors.New("vsock: connection reset")
	ErrClosed      = errors.New("vsock: closed")
	ErrAddrInUse   = errors.New("vsock: port already in use")
	ErrTimeout     = errors.New("vsock: i/o timeout")
)

// Addr implements net.Addr for a vsock (cid, port) endpoint.
type Addr struct {
	CID  uint64
	Port uint32
}

func (a Addr) Network() string { return "vsock" }
func (a Addr) String() string  { return fmt.Sprintf("vsock://%d:%d", a.CID, a.Port) }

type header struct {
	srcCID   uint64
	dstCID   uint64
	srcPort  uint32
	dstPort  uint32
	length   uint32
	typ      uint16
	op       uint16
	flags    uint32
	bufAlloc uint32
	fwdCnt   uint32
}

func decodeHeader(b []byte) header {
	return header{
		srcCID:   binary.LittleEndian.Uint64(b[0:8]),
		dstCID:   binary.LittleEndian.Uint64(b[8:16]),
		srcPort:  binary.LittleEndian.Uint32(b[16:20]),
		dstPort:  binary.LittleEndian.Uint32(b[20:24]),
		length:   binary.LittleEndian.Uint32(b[24:28]),
		typ:      binary.LittleEndian.Uint16(b[28:30]),
		op:       binary.LittleEndian.Uint16(b[30:32]),
		flags:    binary.LittleEndian.Uint32(b[32:36]),
		bufAlloc: binary.LittleEndian.Uint32(b[36:40]),
		fwdCnt:   binary.LittleEndian.Uint32(b[40:44]),
	}
}

func encodePacket(h header, payload []byte) []byte {
	pkt := make([]byte, HeaderSize+len(payload))
	binary.LittleEndian.PutUint64(pkt[0:8], h.srcCID)
	binary.LittleEndian.PutUint64(pkt[8:16], h.dstCID)
	binary.LittleEndian.PutUint32(pkt[16:20], h.srcPort)
	binary.LittleEndian.PutUint32(pkt[20:24], h.dstPort)
	binary.LittleEndian.PutUint32(pkt[24:28], uint32(len(payload)))
	binary.LittleEndian.PutUint16(pkt[28:30], h.typ)
	binary.LittleEndian.PutUint16(pkt[30:32], h.op)
	binary.LittleEndian.PutUint32(pkt[32:36], h.flags)
	binary.LittleEndian.PutUint32(pkt[36:40], h.bufAlloc)
	binary.LittleEndian.PutUint32(pkt[40:44], h.fwdCnt)
	copy(pkt[HeaderSize:], payload)
	return pkt
}

type connKey struct {
	localPort  uint32
	remotePort uint32
}

// Host implements the kwvsock device and host-side AF_VSOCK connection multiplexer.
type Host struct {
	vm *runtime.VM

	initCh   chan struct{}
	initOnce sync.Once
	guestCID atomic.Uint64
	rxMax    atomic.Uint32

	txMu    sync.Mutex
	toGuest [][]byte

	mu        sync.Mutex
	closed    bool
	nextPort  uint32
	conns     map[connKey]*Conn
	listeners map[uint32]*Listener
}

// NewHost attaches a kwvsock transport to vm.
func NewHost(vm *runtime.VM) *Host {
	h := &Host{
		vm:        vm,
		initCh:    make(chan struct{}),
		nextPort:  firstHostPort,
		conns:     make(map[connKey]*Conn),
		listeners: make(map[uint32]*Listener),
	}
	h.rxMax.Store(defaultRxMax)
	vm.SetDeviceHandler(abi.DevVsock, h.handleDeviceCall)
	vm.RegisterStopHook(h.Close)
	return h
}

// WaitReady waits until the guest kernel has initialized kwvsock or ctx expires.
func (h *Host) WaitReady(ctx context.Context) error {
	select {
	case <-h.initCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close shuts down the vsock host, resetting all open connections and closing listeners.
func (h *Host) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	conns := make([]*Conn, 0, len(h.conns))
	for _, c := range h.conns {
		conns = append(conns, c)
	}
	h.conns = make(map[connKey]*Conn)
	listeners := make([]*Listener, 0, len(h.listeners))
	for _, l := range h.listeners {
		listeners = append(listeners, l)
	}
	h.listeners = make(map[uint32]*Listener)
	h.mu.Unlock()

	for _, l := range listeners {
		l.closeInternal()
	}
	for _, c := range conns {
		c.abort(ErrClosed)
	}

	h.txMu.Lock()
	h.toGuest = nil
	h.txMu.Unlock()
}

// queueLocked appends a packet while h.mu protects the connection state.
func (h *Host) queueLocked(pkt []byte) {
	h.txMu.Lock()
	h.toGuest = append(h.toGuest, pkt)
	h.txMu.Unlock()
}

func (h *Host) deliver(pkt []byte) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.queueLocked(pkt)
	h.mu.Unlock()
	h.vm.RaiseIRQ(abi.IRQVsock)
}

func (h *Host) handleDeviceCall(vm *runtime.VM, req *abi.DeviceReq) int32 {
	switch req.OpID {
	case abi.OpVsockInit:
		cid := uint64(uint32(req.Args[0]))
		rxMax := uint32(req.Args[1])
		if cid == 0 {
			cid = GuestCID
		}
		if rxMax < HeaderSize+64 {
			rxMax = defaultRxMax
		}
		h.guestCID.Store(cid)
		h.rxMax.Store(rxMax)
		h.initOnce.Do(func() { close(h.initCh) })
		req.Result = 0
		return 0

	case abi.OpVsockSend:
		hdrGPA := req.Args[0]
		dataGPA := req.Args[1]
		dataLen := uint32(req.Args[2])
		// Mandatory synchronous copy inside callback (guest reuses buffers after return).
		hdrSlice, ok := vm.SliceRO(hdrGPA, HeaderSize)
		if !ok {
			req.Result = abi.ErrnoEFAULT
			return 0
		}
		hdr := decodeHeader(hdrSlice)
		var payload []byte
		if dataLen > 0 {
			p, ok := vm.CopyFromGuest(dataGPA, uint64(dataLen))
			if !ok {
				req.Result = abi.ErrnoEFAULT
				return 0
			}
			payload = p
		}
		h.onGuestPacket(hdr, payload)
		req.Result = 0
		return 0

	case abi.OpVsockRxLen:
		h.txMu.Lock()
		var n int
		if len(h.toGuest) > 0 {
			n = len(h.toGuest[0])
		}
		h.txMu.Unlock()
		req.Result = int64(n)
		return 0

	case abi.OpVsockRecv:
		bufGPA := req.Args[0]
		maxLen := uint32(req.Args[1])
		h.txMu.Lock()
		if len(h.toGuest) == 0 {
			h.txMu.Unlock()
			req.Result = 0
			return 0
		}
		pkt := h.toGuest[0]
		h.toGuest[0] = nil
		h.toGuest = h.toGuest[1:]
		if len(h.toGuest) == 0 {
			h.toGuest = nil
		}
		h.txMu.Unlock()

		if bufGPA != 0 {
			copyLen := len(pkt)
			if uint32(copyLen) > maxLen {
				copyLen = int(maxLen)
			}
			if !vm.WriteToGuest(bufGPA, pkt[:copyLen]) {
				req.Result = abi.ErrnoEFAULT
				return 0
			}
		}
		req.Result = int64(len(pkt))
		return 0

	case abi.OpVsockKeep:
		req.Result = 0
		return 0

	default:
		req.Result = abi.ErrnoENODEV
		return int32(abi.ErrnoENODEV)
	}
}

func (h *Host) sendRST(localPort, remotePort uint32) {
	cid := h.guestCID.Load()
	if cid == 0 {
		cid = GuestCID
	}
	h.deliver(encodePacket(header{
		srcCID:   HostCID,
		dstCID:   cid,
		srcPort:  localPort,
		dstPort:  remotePort,
		typ:      TypeStream,
		op:       OpRst,
		bufAlloc: defaultBufAlloc,
	}, nil))
}

func (h *Host) onGuestPacket(hdr header, payload []byte) {
	if hdr.typ != TypeStream {
		h.sendRST(hdr.dstPort, hdr.srcPort)
		return
	}

	key := connKey{localPort: hdr.dstPort, remotePort: hdr.srcPort}

	if hdr.op == OpRequest {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			h.sendRST(hdr.dstPort, hdr.srcPort)
			return
		}
		l := h.listeners[hdr.dstPort]
		// Only this path publishes connections, under h.mu. Accept can
		// free a slot but cannot fill it, so the send below cannot block.
		if l == nil || len(l.accept) == cap(l.accept) {
			h.mu.Unlock()
			h.sendRST(hdr.dstPort, hdr.srcPort)
			return
		}
		if _, exists := h.conns[key]; exists {
			h.mu.Unlock()
			h.sendRST(hdr.dstPort, hdr.srcPort)
			return
		}
		c := newConn(h, hdr.dstPort, hdr.srcPort, true)
		c.peerBufAlloc = hdr.bufAlloc
		c.peerFwdCnt = hdr.fwdCnt
		h.conns[key] = c
		// A pipe relay may send OPEN as soon as Accept returns. Linux
		// rejects data received before the connection response (EPROTO).
		h.queueLocked(c.sendPacketLocked(OpResponse, 0, nil))
		l.accept <- c
		h.mu.Unlock()
		h.vm.RaiseIRQ(abi.IRQVsock)
		return
	}

	h.mu.Lock()
	c := h.conns[key]
	h.mu.Unlock()
	if c == nil {
		if hdr.op != OpRst {
			h.sendRST(hdr.dstPort, hdr.srcPort)
		}
		return
	}
	c.handleGuestPacket(hdr, payload)
}

func (h *Host) removeConn(c *Conn) {
	h.mu.Lock()
	key := connKey{localPort: c.localPort, remotePort: c.remotePort}
	if h.conns[key] == c {
		delete(h.conns, key)
	}
	h.mu.Unlock()
}

// DialContext connects from the host (CID 2) to a guest listener on guestPort (CID 3).
func (h *Host) DialContext(ctx context.Context, guestPort uint32) (*Conn, error) {
	if err := h.WaitReady(ctx); err != nil {
		return nil, err
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, ErrClosed
	}
	var localPort uint32
	for tries := 0; tries < 16384; tries++ {
		p := h.nextPort
		h.nextPort++
		if h.nextPort < firstHostPort || h.nextPort == 0xffffffff {
			h.nextPort = firstHostPort
		}
		key := connKey{localPort: p, remotePort: guestPort}
		if _, exists := h.conns[key]; !exists {
			localPort = p
			break
		}
	}
	if localPort == 0 {
		h.mu.Unlock()
		return nil, errors.New("vsock: no ephemeral host ports available")
	}

	c := newConn(h, localPort, guestPort, false)
	h.conns[connKey{localPort: localPort, remotePort: guestPort}] = c
	h.mu.Unlock()

	c.sendControl(OpRequest, 0)

	select {
	case err := <-c.estCh:
		if err != nil {
			h.removeConn(c)
			return nil, err
		}
		return c, nil
	case <-ctx.Done():
		c.reset()
		return nil, ctx.Err()
	}
}

// Listen binds a host-side vsock listener on port (for guest connections to CID 2:port).
func (h *Host) Listen(port uint32) (*Listener, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, ErrClosed
	}
	if _, exists := h.listeners[port]; exists {
		return nil, ErrAddrInUse
	}
	l := &Listener{
		host:   h,
		port:   port,
		accept: make(chan *Conn, listenerBacklog),
		done:   make(chan struct{}),
	}
	h.listeners[port] = l
	return l, nil
}

// Listener implements net.Listener over kwvsock.
type Listener struct {
	host   *Host
	port   uint32
	accept chan *Conn
	done   chan struct{}
	mu     sync.Mutex
	closed bool
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.host.mu.Lock()
	if l.host.listeners[l.port] == l {
		delete(l.host.listeners, l.port)
	}
	l.host.mu.Unlock()
	l.closeInternal()
	return nil
}

func (l *Listener) closeInternal() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	close(l.done)
	l.mu.Unlock()

	for {
		select {
		case c := <-l.accept:
			c.reset()
		default:
			return
		}
	}
}

func (l *Listener) Addr() net.Addr {
	return Addr{CID: HostCID, Port: l.port}
}

// Conn implements net.Conn over a single kwvsock stream with virtio-vsock credit flow control.
type Conn struct {
	host       *Host
	localPort  uint32
	remotePort uint32

	estCh   chan error
	estOnce sync.Once

	mu           sync.Mutex
	established  bool
	closed       bool
	peerShutSend bool
	peerShutRcv  bool
	localShut    uint32
	err          error

	// Receive state (host rx window)
	rxBuf   []byte
	fwdCnt  uint32
	sentFwd uint32
	rxCh    chan struct{}

	// Transmit state (guest rx credit)
	peerBufAlloc uint32
	peerFwdCnt   uint32
	txCnt        uint32
	txCh         chan struct{}

	readDeadline  time.Time
	writeDeadline time.Time
	deadlineCh    chan struct{}
}

func newConn(h *Host, localPort, remotePort uint32, established bool) *Conn {
	return &Conn{
		host:        h,
		localPort:   localPort,
		remotePort:  remotePort,
		estCh:       make(chan error, 1),
		established: established,
		rxCh:        make(chan struct{}, 1),
		txCh:        make(chan struct{}, 1),
		deadlineCh:  make(chan struct{}),
	}
}

func signalCh(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (c *Conn) sendPacketLocked(op uint16, flags uint32, payload []byte) []byte {
	cid := c.host.guestCID.Load()
	if cid == 0 {
		cid = GuestCID
	}
	c.sentFwd = c.fwdCnt
	return encodePacket(header{
		srcCID:   HostCID,
		dstCID:   cid,
		srcPort:  c.localPort,
		dstPort:  c.remotePort,
		typ:      TypeStream,
		op:       op,
		flags:    flags,
		bufAlloc: defaultBufAlloc,
		fwdCnt:   c.fwdCnt,
	}, payload)
}

func (c *Conn) sendControl(op uint16, flags uint32) {
	c.mu.Lock()
	pkt := c.sendPacketLocked(op, flags, nil)
	c.mu.Unlock()
	c.host.deliver(pkt)
}

func (c *Conn) handleGuestPacket(hdr header, payload []byte) {
	var reply []byte
	var remove bool

	c.mu.Lock()
	c.peerBufAlloc = hdr.bufAlloc
	c.peerFwdCnt = hdr.fwdCnt

	switch hdr.op {
	case OpResponse:
		if !c.established && !c.closed {
			c.established = true
			c.estOnce.Do(func() { c.estCh <- nil })
		}

	case OpRW:
		if !c.closed && len(payload) > 0 {
			if c.localShut&ShutdownRcv != 0 {
				c.fwdCnt += uint32(len(payload))
			} else {
				c.rxBuf = append(c.rxBuf, payload...)
				signalCh(c.rxCh)
			}
		}

	case OpShutdown:
		if hdr.flags&ShutdownSend != 0 {
			c.peerShutSend = true
			signalCh(c.rxCh)
		}
		if hdr.flags&ShutdownRcv != 0 {
			c.peerShutRcv = true
			signalCh(c.txCh)
		}
		if c.peerShutSend && c.peerShutRcv && !c.closed {
			reply = c.sendPacketLocked(OpRst, 0, nil)
			c.closed = true
			remove = true
			signalCh(c.rxCh)
			signalCh(c.txCh)
		}

	case OpRst:
		if !c.established {
			c.estOnce.Do(func() { c.estCh <- ErrConnRefused })
		}
		if !c.closed {
			if !(c.peerShutSend && (c.localShut&ShutdownSend) != 0) && c.err == nil {
				c.err = ErrConnReset
			}
			c.closed = true
			remove = true
			signalCh(c.rxCh)
			signalCh(c.txCh)
		}

	case OpCreditRequest:
		if !c.closed {
			reply = c.sendPacketLocked(OpCreditUpdate, 0, nil)
		}

	case OpCreditUpdate:
		// Credit fields updated above.
	}

	signalCh(c.txCh)
	c.mu.Unlock()

	if reply != nil {
		c.host.deliver(reply)
	}
	if remove {
		c.host.removeConn(c)
	}
}

func (c *Conn) peerCreditLocked() uint32 {
	inFlight := c.txCnt - c.peerFwdCnt
	if inFlight >= c.peerBufAlloc {
		return 0
	}
	return c.peerBufAlloc - inFlight
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if len(c.rxBuf) > 0 {
			n := copy(p, c.rxBuf)
			if n == len(c.rxBuf) {
				c.rxBuf = c.rxBuf[:0]
			} else {
				c.rxBuf = append(c.rxBuf[:0], c.rxBuf[n:]...)
			}
			c.fwdCnt += uint32(n)
			var creditPkt []byte
			if !c.closed && !c.peerShutSend && (c.fwdCnt-c.sentFwd) >= defaultBufAlloc/2 {
				creditPkt = c.sendPacketLocked(OpCreditUpdate, 0, nil)
			}
			c.mu.Unlock()
			if creditPkt != nil {
				c.host.deliver(creditPkt)
			}
			return n, nil
		}
		if c.peerShutSend {
			c.mu.Unlock()
			return 0, io.EOF
		}
		if c.closed {
			err := c.err
			c.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		dl := c.readDeadline
		dlCh := c.deadlineCh
		c.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, ErrTimeout
			}
			timer = time.NewTimer(rem)
			timerC = timer.C
		}

		select {
		case <-c.rxCh:
			if timer != nil {
				timer.Stop()
			}
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
			return 0, ErrTimeout
		}
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	maxPayload := c.host.rxMax.Load()
	if maxPayload <= HeaderSize {
		maxPayload = defaultRxMax
	}
	maxPayload -= HeaderSize

	written := 0
	for written < len(p) {
		c.mu.Lock()
		if c.closed {
			err := c.err
			c.mu.Unlock()
			if err == nil {
				err = net.ErrClosed
			}
			return written, err
		}
		if c.peerShutRcv || c.localShut&ShutdownSend != 0 {
			c.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		credit := c.peerCreditLocked()
		if credit > 0 {
			chunk := uint32(len(p) - written)
			if chunk > credit {
				chunk = credit
			}
			if chunk > maxPayload {
				chunk = maxPayload
			}
			c.txCnt += chunk
			pkt := c.sendPacketLocked(OpRW, 0, p[written:written+int(chunk)])
			c.mu.Unlock()
			c.host.deliver(pkt)
			written += int(chunk)
			continue
		}
		dl := c.writeDeadline
		dlCh := c.deadlineCh
		reqPkt := c.sendPacketLocked(OpCreditRequest, 0, nil)
		c.mu.Unlock()

		c.host.deliver(reqPkt)

		waitDur := creditRetryPeriod
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return written, ErrTimeout
			}
			if rem < waitDur {
				waitDur = rem
			}
		}
		t := time.NewTimer(waitDur)
		select {
		case <-c.txCh:
			t.Stop()
		case <-dlCh:
			t.Stop()
		case <-t.C:
		}
	}
	return written, nil
}

// CloseWrite shuts down the host's sending side (half-close).
func (c *Conn) CloseWrite() error {
	c.mu.Lock()
	if c.closed || c.localShut&ShutdownSend != 0 {
		c.mu.Unlock()
		return nil
	}
	c.localShut |= ShutdownSend
	pkt := c.sendPacketLocked(OpShutdown, ShutdownSend, nil)
	c.mu.Unlock()
	c.host.deliver(pkt)
	return nil
}

func (c *Conn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.localShut |= ShutdownRcv | ShutdownSend
	pkt := c.sendPacketLocked(OpRst, 0, nil)
	signalCh(c.rxCh)
	signalCh(c.txCh)
	c.mu.Unlock()

	c.estOnce.Do(func() { c.estCh <- ErrClosed })
	c.host.deliver(pkt)
	c.host.removeConn(c)
	return nil
}

func (c *Conn) reset() {
	_ = c.Close()
}

func (c *Conn) abort(err error) {
	c.mu.Lock()
	if !c.closed {
		if c.err == nil {
			c.err = err
		}
		c.closed = true
		signalCh(c.rxCh)
		signalCh(c.txCh)
	}
	c.mu.Unlock()
	c.estOnce.Do(func() { c.estCh <- err })
}

func (c *Conn) LocalAddr() net.Addr {
	return Addr{CID: HostCID, Port: c.localPort}
}

func (c *Conn) RemoteAddr() net.Addr {
	cid := c.host.guestCID.Load()
	if cid == 0 {
		cid = GuestCID
	}
	return Addr{CID: cid, Port: c.remotePort}
}

func (c *Conn) bumpDeadline() {
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.bumpDeadline()
	c.mu.Unlock()
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.bumpDeadline()
	c.mu.Unlock()
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.bumpDeadline()
	c.mu.Unlock()
	return nil
}
