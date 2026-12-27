// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package fs9p

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/hugelgupf/p9/p9"
	"unkernel-host/internal/vsock"
)

const (
	// DefaultPort is the vsock port on which the host serves 9P2000.L (kwbox 9p).
	DefaultPort uint32 = 564

	msgRlerror  uint8 = 7
	msgTversion uint8 = 100
	msgRversion uint8 = 101
	msgTauth    uint8 = 102
	msgTattach  uint8 = 104

	p9HdrLen     = 7
	p9MaxMSize   = 1 << 20 // 1 MiB
	p9MinMSize   = 4096
	p9VersionStr = "9P2000.L"

	errnoENOENT     uint32 = 2
	errnoEBADF      uint32 = 9
	errnoEBUSY      uint32 = 16
	errnoEPROTO     uint32 = 71
	errnoEOPNOTSUPP uint32 = 95
)

// ExportBackend is a 9P Attacher that also owns host resources (e.g. *os.Root)
// released when the export is removed or the router closes.
type ExportBackend interface {
	p9.Attacher
	Close() error
}

type exportEntry struct {
	name       string
	backend    ExportBackend
	inUse      bool
	removed    bool
	activeConn net.Conn
	connDone   chan struct{}
}

// ExportRouter listens on kwvsock port 564 and exclusively binds each incoming
// 9P connection to the Export named by its first Tattach.aname. A second
// connection attempting to attach an already-active Export is rejected with EBUSY.
type ExportRouter struct {
	ln     net.Listener
	mu     sync.Mutex
	closed bool
	nextID uint64
	exps   map[string]*exportEntry
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup

	busyRejects atomic.Uint64
}

// NewExportRouter starts listening on vsock port 564 (or custom port if port != 0).
func NewExportRouter(vh *vsock.Host, port uint32) (*ExportRouter, error) {
	if port == 0 {
		port = DefaultPort
	}
	ln, err := vh.Listen(port)
	if err != nil {
		return nil, fmt.Errorf("fs9p: listen vsock:%d: %w", port, err)
	}
	r := &ExportRouter{
		ln:    ln,
		exps:  make(map[string]*exportEntry),
		conns: make(map[net.Conn]struct{}),
	}
	r.wg.Add(1)
	go r.acceptLoop()
	return r, nil
}

// NewExportRouterOnListener creates an ExportRouter on an arbitrary net.Listener (for unit tests).
func NewExportRouterOnListener(ln net.Listener) *ExportRouter {
	r := &ExportRouter{
		ln:    ln,
		exps:  make(map[string]*exportEntry),
		conns: make(map[net.Conn]struct{}),
	}
	r.wg.Add(1)
	go r.acceptLoop()
	return r
}

// BusyRejects returns the number of duplicate Tattach attempts rejected with EBUSY.
func (r *ExportRouter) BusyRejects() uint64 { return r.busyRejects.Load() }

// AddExport registers an export backend under name (auto-assigned "m1", "m2", ... if empty).
func (r *ExportRouter) AddExport(name string, backend ExportBackend) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return "", errors.New("fs9p: router closed")
	}
	if name == "" {
		// Boot exports may already occupy names in the automatic sequence.
		for {
			r.nextID++
			name = fmt.Sprintf("m%d", r.nextID)
			if _, exists := r.exps[name]; !exists {
				break
			}
		}
	} else if _, exists := r.exps[name]; exists {
		return "", fmt.Errorf("fs9p: export %q already registered", name)
	}
	r.exps[name] = &exportEntry{
		name:    name,
		backend: backend,
	}
	return name, nil
}

// IsAttached reports whether an export currently has an active 9P connection.
func (r *ExportRouter) IsAttached(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.exps[name]
	return e != nil && e.inUse
}

// RemoveExport unregisters an export, closes its active connection if any, waits
// for the connection handler to release it, and closes the underlying backend.
func (r *ExportRouter) RemoveExport(name string) error {
	r.mu.Lock()
	e, ok := r.exps[name]
	if !ok {
		r.mu.Unlock()
		return nil
	}
	e.removed = true
	delete(r.exps, name)
	conn := e.activeConn
	done := e.connDone
	r.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	if done != nil {
		<-done
	}
	return e.backend.Close()
}

// Close shuts down the router listener, closes all active connections, waits for
// all goroutines to exit cleanly, and closes every registered export backend.
func (r *ExportRouter) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	exps := make([]*exportEntry, 0, len(r.exps))
	for _, e := range r.exps {
		e.removed = true
		exps = append(exps, e)
	}
	r.exps = make(map[string]*exportEntry)
	conns := make([]net.Conn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()

	_ = r.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	r.wg.Wait()

	for _, e := range exps {
		_ = e.backend.Close()
	}
}

func (r *ExportRouter) acceptLoop() {
	defer r.wg.Done()
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			_ = conn.Close()
			return
		}
		r.conns[conn] = struct{}{}
		r.wg.Add(1)
		r.mu.Unlock()

		go func(c net.Conn) {
			defer r.wg.Done()
			defer func() {
				_ = c.Close()
				r.mu.Lock()
				delete(r.conns, c)
				r.mu.Unlock()
			}()
			r.handleConn(c)
		}(conn)
	}
}

func (r *ExportRouter) acquireExport(aname string, conn net.Conn) (*exportEntry, uint32) {
	key := strings.TrimPrefix(aname, "/")
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errnoENOENT
	}
	e, ok := r.exps[key]
	if !ok || e.removed {
		return nil, errnoENOENT
	}
	if e.inUse {
		r.busyRejects.Add(1)
		return nil, errnoEBUSY
	}
	e.inUse = true
	e.activeConn = conn
	e.connDone = make(chan struct{})
	return e, 0
}

func (r *ExportRouter) releaseExport(e *exportEntry, conn net.Conn) {
	r.mu.Lock()
	var done chan struct{}
	if e.activeConn == conn {
		e.inUse = false
		e.activeConn = nil
		done = e.connDone
		e.connDone = nil
	}
	r.mu.Unlock()
	if done != nil {
		close(done)
	}
}

func (r *ExportRouter) handleConn(conn net.Conn) {
	var tversionFrame []byte

	for {
		frame, err := read9PFrame(conn)
		if err != nil {
			return
		}
		if len(frame) < p9HdrLen {
			return
		}
		msgType := frame[4]
		tag := binary.LittleEndian.Uint16(frame[5:7])

		switch msgType {
		case msgTversion:
			msize, ver, ok := parseTversion(frame)
			if !ok {
				_ = writeRlerror(conn, tag, errnoEPROTO)
				return
			}
			if msize > p9MaxMSize {
				msize = p9MaxMSize
			}
			if msize < p9MinMSize {
				msize = p9MinMSize
			}
			replyVer := "unknown"
			if strings.HasPrefix(ver, p9VersionStr) {
				replyVer = p9VersionStr
			}
			if err := writeRversion(conn, tag, msize, replyVer); err != nil {
				return
			}
			if replyVer == "unknown" {
				return
			}
			// Save normalized Tversion frame to replay to p9.Server once Tattach arrives.
			tversionFrame = encodeTversion(tag, msize, p9VersionStr)

		case msgTauth:
			_ = writeRlerror(conn, tag, errnoEOPNOTSUPP)

		case msgTattach:
			if tversionFrame == nil {
				_ = writeRlerror(conn, tag, errnoEPROTO)
				return
			}
			fid, afid, uname, aname, nuname, ok := parseTattach(frame)
			if !ok {
				_ = writeRlerror(conn, tag, errnoEPROTO)
				return
			}
			exp, errno := r.acquireExport(aname, conn)
			if errno != 0 {
				_ = writeRlerror(conn, tag, errno)
				return
			}
			defer r.releaseExport(exp, conn)

			// Rewrite Tattach with empty aname (both the initial Tattach and any
			// subsequent per-UID Tattach Linux v9fs sends on the same connection
			// with access=client) so hugelgupf/p9 attaches directly to exp.backend's root.
			// Serialize Tattach behind Rversion so hugelgupf/p9's concurrent reader goroutine
			// cannot process Tattach before Tversion finishes initializing connState.
			rewrittenAttach := encodeTattach(tag, fid, afid, uname, "", nuname)
			rversionDone := make(chan struct{})

			replay := &tattachRewritingReadCloser{
				phase0:       tversionFrame,
				phase1:       rewrittenAttach,
				rversionDone: rversionDone,
				closedCh:     make(chan struct{}),
				conn:         conn,
				boundAname:   exp.name,
			}
			filterW := &skipFirstRversionWriteCloser{
				conn:         conn,
				rversionDone: rversionDone,
			}

			srv := p9.NewServer(exp.backend)
			_ = srv.Handle(replay, filterW)
			return

		default:
			_ = writeRlerror(conn, tag, errnoEBADF)
			return
		}
	}
}

// --- Minimal 9P2000.L handshake frame helpers ---

func read9PFrame(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	total := binary.LittleEndian.Uint32(lenBuf[:])
	if total < p9HdrLen || total > p9MaxMSize {
		return nil, fmt.Errorf("fs9p: invalid 9p frame length %d", total)
	}
	frame := make([]byte, total)
	copy(frame[0:4], lenBuf[:])
	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		return nil, err
	}
	return frame, nil
}

func read9PString(b []byte, off int) (string, int, bool) {
	if off+2 > len(b) {
		return "", off, false
	}
	n := int(binary.LittleEndian.Uint16(b[off : off+2]))
	off += 2
	if off+n > len(b) {
		return "", off, false
	}
	return string(b[off : off+n]), off + n, true
}

func parseTversion(frame []byte) (msize uint32, ver string, ok bool) {
	if len(frame) < p9HdrLen+4+2 {
		return 0, "", false
	}
	msize = binary.LittleEndian.Uint32(frame[7:11])
	ver, _, ok = read9PString(frame, 11)
	return msize, ver, ok
}

func encodeTversion(tag uint16, msize uint32, ver string) []byte {
	total := p9HdrLen + 4 + 2 + len(ver)
	b := make([]byte, total)
	binary.LittleEndian.PutUint32(b[0:4], uint32(total))
	b[4] = msgTversion
	binary.LittleEndian.PutUint16(b[5:7], tag)
	binary.LittleEndian.PutUint32(b[7:11], msize)
	binary.LittleEndian.PutUint16(b[11:13], uint16(len(ver)))
	copy(b[13:], ver)
	return b
}

func writeRversion(w io.Writer, tag uint16, msize uint32, ver string) error {
	total := p9HdrLen + 4 + 2 + len(ver)
	b := make([]byte, total)
	binary.LittleEndian.PutUint32(b[0:4], uint32(total))
	b[4] = msgRversion
	binary.LittleEndian.PutUint16(b[5:7], tag)
	binary.LittleEndian.PutUint32(b[7:11], msize)
	binary.LittleEndian.PutUint16(b[11:13], uint16(len(ver)))
	copy(b[13:], ver)
	_, err := w.Write(b)
	return err
}

func writeRlerror(w io.Writer, tag uint16, errno uint32) error {
	var b [p9HdrLen + 4]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(len(b)))
	b[4] = msgRlerror
	binary.LittleEndian.PutUint16(b[5:7], tag)
	binary.LittleEndian.PutUint32(b[7:11], errno)
	_, err := w.Write(b[:])
	return err
}

func parseTattach(frame []byte) (fid, afid uint32, uname, aname string, nuname uint32, ok bool) {
	if len(frame) < p9HdrLen+8 {
		return 0, 0, "", "", 0, false
	}
	fid = binary.LittleEndian.Uint32(frame[7:11])
	afid = binary.LittleEndian.Uint32(frame[11:15])
	var off int
	uname, off, ok = read9PString(frame, 15)
	if !ok {
		return 0, 0, "", "", 0, false
	}
	aname, off, ok = read9PString(frame, off)
	if !ok {
		return 0, 0, "", "", 0, false
	}
	if off+4 <= len(frame) {
		nuname = binary.LittleEndian.Uint32(frame[off : off+4])
	}
	return fid, afid, uname, aname, nuname, true
}

func encodeTattach(tag uint16, fid, afid uint32, uname, aname string, nuname uint32) []byte {
	total := p9HdrLen + 4 + 4 + 2 + len(uname) + 2 + len(aname) + 4
	b := make([]byte, total)
	binary.LittleEndian.PutUint32(b[0:4], uint32(total))
	b[4] = msgTattach
	binary.LittleEndian.PutUint16(b[5:7], tag)
	binary.LittleEndian.PutUint32(b[7:11], fid)
	binary.LittleEndian.PutUint32(b[11:15], afid)
	off := 15
	binary.LittleEndian.PutUint16(b[off:off+2], uint16(len(uname)))
	off += 2
	copy(b[off:], uname)
	off += len(uname)
	binary.LittleEndian.PutUint16(b[off:off+2], uint16(len(aname)))
	off += 2
	copy(b[off:], aname)
	off += len(aname)
	binary.LittleEndian.PutUint32(b[off:off+4], nuname)
	return b
}

// tattachRewritingReadCloser replays the initial Tversion frame, waits until
// p9.Server finishes writing Rversion (avoiding concurrent Tversion/Tattach races
// inside p9.Server), then replays the rewritten Tattach and streams subsequent
// 9P frames from conn (rewriting per-UID Tattach frames for Linux access=client).
type tattachRewritingReadCloser struct {
	phase0       []byte
	phase1       []byte
	rversionDone <-chan struct{}
	waited       bool
	buf          []byte
	conn         net.Conn
	boundAname   string
	closedCh     chan struct{}
	closeOnce    sync.Once
}

func (r *tattachRewritingReadCloser) Read(p []byte) (int, error) {
	if len(r.phase0) > 0 {
		n := copy(p, r.phase0)
		r.phase0 = r.phase0[n:]
		return n, nil
	}
	if !r.waited {
		r.waited = true
		select {
		case <-r.rversionDone:
		case <-r.closedCh:
			return 0, io.EOF
		}
		r.buf = r.phase1
		r.phase1 = nil
	}
	if len(r.buf) == 0 {
		frame, err := read9PFrame(r.conn)
		if err != nil {
			return 0, err
		}
		if len(frame) >= p9HdrLen && frame[4] == msgTattach {
			tag := binary.LittleEndian.Uint16(frame[5:7])
			if fid, afid, uname, aname, nuname, ok := parseTattach(frame); ok {
				trimmed := strings.TrimPrefix(aname, "/")
				if trimmed == "" || trimmed == r.boundAname {
					frame = encodeTattach(tag, fid, afid, uname, "", nuname)
				}
			}
		}
		r.buf = frame
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *tattachRewritingReadCloser) Close() error {
	r.closeOnce.Do(func() {
		if r.closedCh != nil {
			close(r.closedCh)
		}
	})
	return r.conn.Close()
}

// skipFirstRversionWriteCloser drops the single Rversion message produced by p9.Server
// for the replayed Tversion, signals rversionDone, and forwards all subsequent bytes to conn.
type skipFirstRversionWriteCloser struct {
	conn         net.Conn
	rversionDone chan struct{}
	doneOnce     sync.Once
	done         bool
	hdrBuf       [p9HdrLen]byte
	hdrFilled    int
	toDiscard    uint32
}

func (w *skipFirstRversionWriteCloser) markDone() {
	w.done = true
	w.doneOnce.Do(func() {
		if w.rversionDone != nil {
			close(w.rversionDone)
		}
	})
}

func (w *skipFirstRversionWriteCloser) Write(p []byte) (int, error) {
	if w.done {
		return w.conn.Write(p)
	}
	origLen := len(p)

	if w.toDiscard == 0 {
		need := p9HdrLen - w.hdrFilled
		take := len(p)
		if take > need {
			take = need
		}
		copy(w.hdrBuf[w.hdrFilled:], p[:take])
		w.hdrFilled += take
		p = p[take:]
		if w.hdrFilled < p9HdrLen {
			return origLen, nil
		}
		totalLen := binary.LittleEndian.Uint32(w.hdrBuf[0:4])
		if w.hdrBuf[4] != msgRversion || totalLen < p9HdrLen {
			w.markDone()
			if _, err := w.conn.Write(w.hdrBuf[:]); err != nil {
				return 0, err
			}
			if len(p) > 0 {
				if _, err := w.conn.Write(p); err != nil {
					return 0, err
				}
			}
			return origLen, nil
		}
		w.toDiscard = totalLen - p9HdrLen
		if w.toDiscard == 0 {
			w.markDone()
		}
	}

	if !w.done && len(p) > 0 {
		if uint32(len(p)) <= w.toDiscard {
			w.toDiscard -= uint32(len(p))
			if w.toDiscard == 0 {
				w.markDone()
			}
			return origLen, nil
		}
		p = p[w.toDiscard:]
		w.toDiscard = 0
		w.markDone()
	}

	if w.done && len(p) > 0 {
		if _, err := w.conn.Write(p); err != nil {
			return 0, err
		}
	}
	return origLen, nil
}

func (w *skipFirstRversionWriteCloser) Close() error {
	w.markDone()
	return w.conn.Close()
}
