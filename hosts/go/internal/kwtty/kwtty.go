// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package kwtty

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"unkernel-host/internal/vsock"
)

const (
	DefaultPort uint32 = 1022
	Version     uint16 = 1
	MaxWrite           = 4096
	HeaderSize         = 4
	MaxPayload         = 0xffff

	FlagCritical uint8 = 1
	OptCritical  uint8 = 0x80

	// Host -> Guest frames
	FrameOpen   uint8 = 1
	FrameData   uint8 = 2
	FrameResize uint8 = 3
	FrameSignal uint8 = 6
	FrameEOF    uint8 = 7

	// Guest -> Host frames (FrameData = 2 both ways)
	FrameOpened uint8 = 1
	FrameExit   uint8 = 4
	FrameError  uint8 = 5
	FrameStderr uint8 = 8

	// OPEN TLV option tags
	OptTerm    uint8 = 1
	OptEnv     uint8 = 2
	OptArg     uint8 = 3
	OptCwd     uint8 = 4
	OptPipes   uint8 = 5
	OptConnect uint8 = 6
	OptUser    uint8 = 7

	FeaturePipes   uint32 = 1
	FeatureConnect uint32 = 2
	FeatureUser    uint32 = 4

	DefaultTerm = "xterm-256color"
	DefaultCols = 80
	DefaultRows = 24
	RetryDelay  = 50 * time.Millisecond
)

// ExecOptions configures a non-interactive kwtty PIPES command execution.
type ExecOptions struct {
	File      string
	Args      []string
	Cwd       string
	User      string
	Env       map[string]string
	Stdin     []byte
	Port      uint32
	MaxBuffer int // defaults to 64 MiB
}

// ExecResult holds the collected output and exit status of an Exec call.
type ExecResult struct {
	Stdout     []byte
	Stderr     []byte
	ExitCode   int // -1 when terminated by signal
	Signal     int // 0 when exited normally
	CoreDumped bool
}

// PTYOptions configures an interactive PTY session over kwtty.
type PTYOptions struct {
	File string
	Args []string
	Cwd  string
	User string
	Env  map[string]string
	Term string
	Rows uint16
	Cols uint16
	Port uint32
}

// ExitStatus reports how a kwtty session terminated.
type ExitStatus struct {
	ExitCode   int // -1 when terminated by signal
	Signal     int // 0 when exited normally
	CoreDumped bool
	Err        error
}

type frame struct {
	typ     uint8
	flags   uint8
	payload []byte
}

func writeFrame(w io.Writer, typ, flags uint8, payload []byte) error {
	if len(payload) > MaxPayload {
		return fmt.Errorf("kwtty: frame payload %d exceeds %d", len(payload), MaxPayload)
	}
	var hdr [HeaderSize]byte
	hdr[0] = typ
	hdr[1] = flags
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(payload)))
	if len(payload) == 0 {
		_, err := w.Write(hdr[:])
		return err
	}
	buf := make([]byte, HeaderSize+len(payload))
	copy(buf[:HeaderSize], hdr[:])
	copy(buf[HeaderSize:], payload)
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader) (frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return frame{}, err
	}
	n := binary.LittleEndian.Uint16(hdr[2:4])
	var payload []byte
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return frame{}, err
		}
	}
	return frame{typ: hdr[0], flags: hdr[1], payload: payload}, nil
}

func encodeOpenPayload(rows, cols uint16, term string, env map[string]string, file string, args []string, cwd, user string, pipes bool, connectPort uint16) ([]byte, error) {
	var buf bytes.Buffer
	var head [10]byte
	binary.LittleEndian.PutUint16(head[0:2], Version)
	binary.LittleEndian.PutUint16(head[2:4], rows)
	binary.LittleEndian.PutUint16(head[4:6], cols)
	binary.LittleEndian.PutUint16(head[6:8], 0)  // xpixel
	binary.LittleEndian.PutUint16(head[8:10], 0) // ypixel
	buf.Write(head[:])

	addOpt := func(tag uint8, val []byte) {
		var oh [3]byte
		oh[0] = tag
		binary.LittleEndian.PutUint16(oh[1:3], uint16(len(val)))
		buf.Write(oh[:])
		buf.Write(val)
	}

	if term != "" {
		addOpt(OptTerm, []byte(term))
	}
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("kwtty: invalid env var %q", k)
		}
		addOpt(OptEnv, []byte(k+"="+v))
	}
	if file != "" {
		if strings.ContainsRune(file, 0) {
			return nil, errors.New("kwtty: program name contains NUL")
		}
		addOpt(OptArg|OptCritical, []byte(file))
		for _, a := range args {
			if strings.ContainsRune(a, 0) {
				return nil, errors.New("kwtty: argument contains NUL")
			}
			addOpt(OptArg|OptCritical, []byte(a))
		}
	}
	if cwd != "" {
		if strings.ContainsRune(cwd, 0) {
			return nil, errors.New("kwtty: cwd contains NUL")
		}
		addOpt(OptCwd|OptCritical, []byte(cwd))
	}
	if pipes {
		addOpt(OptPipes|OptCritical, nil)
	}
	if connectPort != 0 {
		var p [2]byte
		binary.LittleEndian.PutUint16(p[:], connectPort)
		addOpt(OptConnect|OptCritical, p[:])
	} else {
		tag := OptUser
		if user != "" && user != "root" && user != "0" {
			tag |= OptCritical
		}
		addOpt(tag, []byte(user))
	}

	if buf.Len() > MaxPayload {
		return nil, fmt.Errorf("kwtty: OPEN frame too large (%d bytes)", buf.Len())
	}
	return buf.Bytes(), nil
}

// Dial retries connecting to the guest kwtty daemon while the guest is booting.
func Dial(ctx context.Context, vh *vsock.Host, port uint32) (*vsock.Conn, error) {
	if port == 0 {
		port = DefaultPort
	}
	for {
		c, err := vh.DialContext(ctx, port)
		if err == nil {
			return c, nil
		}
		if !errors.Is(err, vsock.ErrConnRefused) {
			return nil, err
		}
		t := time.NewTimer(RetryDelay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func handshakeOpened(ctx context.Context, conn net.Conn) (version uint16, features, pid, pts uint32, err error) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	defer stopCancel()

	for {
		fr, err := readFrame(conn)
		if err != nil {
			if ctx.Err() != nil {
				return 0, 0, 0, 0, ctx.Err()
			}
			return 0, 0, 0, 0, fmt.Errorf("kwtty: awaiting OPENED: %w", err)
		}
		switch fr.typ {
		case FrameOpened:
			if len(fr.payload) < 14 {
				return 0, 0, 0, 0, fmt.Errorf("kwtty: short OPENED frame (%d bytes)", len(fr.payload))
			}
			version = binary.LittleEndian.Uint16(fr.payload[0:2])
			features = binary.LittleEndian.Uint32(fr.payload[2:6])
			pid = binary.LittleEndian.Uint32(fr.payload[6:10])
			pts = binary.LittleEndian.Uint32(fr.payload[10:14])
			return version, features, pid, pts, nil
		case FrameError:
			return 0, 0, 0, 0, fmt.Errorf("kwtty: %s", string(fr.payload))
		default:
			if fr.flags&FlagCritical != 0 {
				return 0, 0, 0, 0, fmt.Errorf("kwtty: unknown critical frame %d", fr.typ)
			}
		}
	}
}

// Exec runs a command in the guest over kwtty PIPES mode and collects stdout, stderr, and exit status.
func Exec(ctx context.Context, vh *vsock.Host, opts ExecOptions) (ExecResult, error) {
	if opts.File == "" {
		return ExecResult{}, errors.New("kwtty: Exec requires a command file")
	}
	conn, err := Dial(ctx, vh, opts.Port)
	if err != nil {
		return ExecResult{}, err
	}
	return ExecConn(ctx, conn, opts, nil, nil, nil)
}

// ExecConn runs a PIPES command on an already connected kwtty stream.
// A nil stream uses the buffered Exec API. A streaming caller owns stdin
// and must unblock a pending read if the process exits before EOF.
func ExecConn(ctx context.Context, conn net.Conn, opts ExecOptions, in io.Reader, out, errOut io.Writer) (ExecResult, error) {
	maxBuf := opts.MaxBuffer
	if maxBuf <= 0 {
		maxBuf = 64 << 20
	}

	defer conn.Close()

	openPayload, err := encodeOpenPayload(0, 0, "", opts.Env, opts.File, opts.Args, opts.Cwd, opts.User, true, 0)
	if err != nil {
		return ExecResult{}, err
	}
	if err := writeFrame(conn, FrameOpen, FlagCritical, openPayload); err != nil {
		return ExecResult{}, err
	}

	if _, _, _, _, err := handshakeOpened(ctx, conn); err != nil {
		return ExecResult{}, err
	}

	// Send stdin chunks and EOF concurrently so fast commands (like nproc/true)
	// that exit and close the socket before stdin EOF is written still have their
	// DATA/EXIT frames collected cleanly, and large stdin/stdout pipes cannot deadlock.
	var writeMu sync.Mutex
	sendFrame := func(typ, flags uint8, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeFrame(conn, typ, flags, payload)
	}

	stdinDone := make(chan struct{})
	if in == nil {
		in = bytes.NewReader(opts.Stdin)
		defer func() {
			_ = conn.Close()
			<-stdinDone
		}()
	}
	go func() {
		defer close(stdinDone)
		buf := make([]byte, MaxWrite)
		for {
			n, err := in.Read(buf)
			if n > 0 && sendFrame(FrameData, 0, buf[:n]) != nil {
				return
			}
			if err != nil {
				_ = sendFrame(FrameEOF, 0, nil)
				return
			}
		}
	}()

	// On context cancellation, send SIGKILL and unblock reads.
	stopWatch := context.AfterFunc(ctx, func() {
		_ = sendFrame(FrameSignal, FlagCritical, []byte("KILL"))
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	})
	defer stopWatch()

	var stdout, stderr bytes.Buffer
	for {
		fr, err := readFrame(conn)
		if err != nil {
			if ctx.Err() != nil {
				return ExecResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: -1}, ctx.Err()
			}
			return ExecResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: -1}, fmt.Errorf("kwtty: read frame: %w", err)
		}
		switch fr.typ {
		case FrameData, FrameStderr:
			dst, buf, name := out, &stdout, "stdout"
			if fr.typ == FrameStderr {
				dst, buf, name = errOut, &stderr, "stderr"
			}
			if dst == nil {
				if buf.Len()+len(fr.payload) > maxBuf {
					_ = sendFrame(FrameSignal, FlagCritical, []byte("KILL"))
					return ExecResult{}, fmt.Errorf("kwtty: %s exceeded maxBuffer", name)
				}
				dst = buf
			}
			if _, err := dst.Write(fr.payload); err != nil {
				return ExecResult{}, err
			}
		case FrameExit:
			if len(fr.payload) < 3 {
				return ExecResult{}, fmt.Errorf("kwtty: short EXIT frame (%d bytes)", len(fr.payload))
			}
			how := fr.payload[0]
			code := int(fr.payload[1])
			core := fr.payload[2] != 0
			res := ExecResult{
				Stdout:     stdout.Bytes(),
				Stderr:     stderr.Bytes(),
				ExitCode:   -1,
				CoreDumped: core,
			}
			if how == 0 {
				res.ExitCode = code
			} else {
				res.Signal = code
			}
			return res, nil
		case FrameError:
			return ExecResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: -1}, fmt.Errorf("kwtty: %s", string(fr.payload))
		default:
			if fr.flags&FlagCritical != 0 {
				return ExecResult{}, fmt.Errorf("kwtty: unknown critical frame %d", fr.typ)
			}
		}
	}
}

// Session represents a live interactive PTY session over kwtty.
type Session struct {
	conn    net.Conn
	PID     uint32
	PTS     uint32
	writeMu sync.Mutex

	pr   *io.PipeReader
	pw   *io.PipeWriter
	done chan struct{}

	statusMu sync.Mutex
	status   ExitStatus

	closeOnce sync.Once
}

// OpenPTY starts an interactive PTY session (login shell if opts.File is empty).
func OpenPTY(ctx context.Context, vh *vsock.Host, opts PTYOptions) (*Session, error) {
	conn, err := Dial(ctx, vh, opts.Port)
	if err != nil {
		return nil, err
	}

	return OpenPTYConn(ctx, conn, opts)
}

// OpenPTYConn starts a PTY session on an already connected kwtty stream.
func OpenPTYConn(ctx context.Context, conn net.Conn, opts PTYOptions) (*Session, error) {
	rows := opts.Rows
	cols := opts.Cols
	if rows == 0 {
		rows = DefaultRows
	}
	if cols == 0 {
		cols = DefaultCols
	}
	termName := opts.Term
	if termName == "" {
		termName = DefaultTerm
	}

	openPayload, err := encodeOpenPayload(rows, cols, termName, opts.Env, opts.File, opts.Args, opts.Cwd, opts.User, false, 0)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := writeFrame(conn, FrameOpen, FlagCritical, openPayload); err != nil {
		_ = conn.Close()
		return nil, err
	}

	_, _, pid, pts, err := handshakeOpened(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	pr, pw := io.Pipe()
	s := &Session{
		conn: conn,
		PID:  pid,
		PTS:  pts,
		pr:   pr,
		pw:   pw,
		done: make(chan struct{}),
	}
	go s.readLoop()
	return s, nil
}

func (s *Session) readLoop() {
	defer close(s.done)
	defer s.pw.Close()

	for {
		fr, err := readFrame(s.conn)
		if err != nil {
			s.setStatus(ExitStatus{ExitCode: -1, Err: err})
			return
		}
		switch fr.typ {
		case FrameData, FrameStderr:
			if len(fr.payload) > 0 {
				if _, werr := s.pw.Write(fr.payload); werr != nil {
					return
				}
			}
		case FrameExit:
			if len(fr.payload) >= 3 {
				st := ExitStatus{ExitCode: -1, CoreDumped: fr.payload[2] != 0}
				if fr.payload[0] == 0 {
					st.ExitCode = int(fr.payload[1])
				} else {
					st.Signal = int(fr.payload[1])
				}
				s.setStatus(st)
			} else {
				s.setStatus(ExitStatus{ExitCode: -1, Err: errors.New("kwtty: short EXIT frame")})
			}
			return
		case FrameError:
			s.setStatus(ExitStatus{ExitCode: -1, Err: fmt.Errorf("kwtty: %s", string(fr.payload))})
			return
		default:
			if fr.flags&FlagCritical != 0 {
				s.setStatus(ExitStatus{ExitCode: -1, Err: fmt.Errorf("kwtty: unknown critical frame %d", fr.typ)})
				return
			}
		}
	}
}

func (s *Session) setStatus(st ExitStatus) {
	s.statusMu.Lock()
	s.status = st
	s.statusMu.Unlock()
}

// Read reads PTY output bytes from the guest.
func (s *Session) Read(p []byte) (int, error) {
	return s.pr.Read(p)
}

// Write sends input bytes to the guest PTY in <= 4096-byte DATA frames.
func (s *Session) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	total := 0
	for total < len(p) {
		end := total + MaxWrite
		if end > len(p) {
			end = len(p)
		}
		if err := writeFrame(s.conn, FrameData, 0, p[total:end]); err != nil {
			return total, err
		}
		total = end
	}
	return total, nil
}

// Resize sends a RESIZE frame (rows, cols) to the guest PTY (triggers SIGWINCH).
func (s *Session) Resize(rows, cols uint16) error {
	if rows == 0 || cols == 0 {
		return nil
	}
	var payload [8]byte
	binary.LittleEndian.PutUint16(payload[0:2], rows)
	binary.LittleEndian.PutUint16(payload[2:4], cols)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return writeFrame(s.conn, FrameResize, 0, payload[:])
}

// Signal sends a POSIX signal name (without "SIG", e.g. "INT", "TERM", "KILL").
func (s *Session) Signal(sigName string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return writeFrame(s.conn, FrameSignal, FlagCritical, []byte(sigName))
}

// Done returns a channel closed when the session read loop ends.
func (s *Session) Done() <-chan struct{} { return s.done }

// Wait blocks until the session terminates or ctx expires.
func (s *Session) Wait(ctx context.Context) (ExitStatus, error) {
	select {
	case <-s.done:
		s.statusMu.Lock()
		st := s.status
		s.statusMu.Unlock()
		return st, nil
	case <-ctx.Done():
		return ExitStatus{ExitCode: -1}, ctx.Err()
	}
}

// Close closes the underlying vsock connection and pipe. Idempotent.
func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.conn.Close()
		_ = s.pr.Close()
	})
	return err
}

// ConnectGuest opens a raw TCP tunnel to 127.0.0.1:tcpPort inside the guest via kwtty CONNECT.
func ConnectGuest(ctx context.Context, vh *vsock.Host, tcpPort uint16) (net.Conn, error) {
	if tcpPort == 0 {
		return nil, errors.New("kwtty: invalid TCP port 0")
	}
	conn, err := Dial(ctx, vh, DefaultPort)
	if err != nil {
		return nil, err
	}
	openPayload, err := encodeOpenPayload(0, 0, "", nil, "", nil, "", "", false, tcpPort)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := writeFrame(conn, FrameOpen, FlagCritical, openPayload); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, _, _, _, err := handshakeOpened(ctx, conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
