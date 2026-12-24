// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package kwtty

import (
	"bytes"
	"context"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/term"
)

const resizePollInterval = 150 * time.Millisecond

// Terminal connects local keyboard and size events to a guest endpoint.
// Wait owns the endpoint lifetime and any output forwarding. hvc0 output
// already goes directly to the writer configured at VM startup.
type Terminal struct {
	Write     func([]byte) error
	Resize    func(rows, cols uint16)
	Wait      func(context.Context) error
	Quit      func()           // optional local Ctrl-] escape on a real terminal
	LastQuery func() time.Time // optional timestamp of most recent terminal query written to stdout
}

// terminalQueryTracker wraps stdout to detect CSI terminal queries (such as
// busybox ash's ESC[6n cursor position query) that cause the host terminal
// emulator to send an asynchronous reply on stdin.
type terminalQueryTracker struct {
	dst       io.Writer
	mu        sync.Mutex
	tail      [8]byte
	tailLen   int
	lastQuery atomic.Int64
}

func (q *terminalQueryTracker) Write(p []byte) (int, error) {
	n, err := q.dst.Write(p)
	if n > 0 {
		q.scan(p[:n])
	}
	return n, err
}

func (q *terminalQueryTracker) LastQuery() time.Time {
	ns := q.lastQuery.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (q *terminalQueryTracker) scan(p []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.tailLen > 0 || bytes.IndexByte(p, 0x1b) >= 0 {
		var combined []byte
		if q.tailLen > 0 {
			combined = make([]byte, q.tailLen+len(p))
			copy(combined, q.tail[:q.tailLen])
			copy(combined[q.tailLen:], p)
		} else {
			combined = p
		}
		if hasTerminalQuery(combined) {
			q.lastQuery.Store(time.Now().UnixNano())
		}
	}
	if len(p) >= len(q.tail) {
		copy(q.tail[:], p[len(p)-len(q.tail):])
		q.tailLen = len(q.tail)
	} else {
		keep := len(q.tail) - len(p)
		if keep > q.tailLen {
			keep = q.tailLen
		}
		if keep > 0 && keep < q.tailLen {
			copy(q.tail[:keep], q.tail[q.tailLen-keep:q.tailLen])
		}
		copy(q.tail[keep:], p)
		q.tailLen = keep + len(p)
	}
}

func hasTerminalQuery(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != 0x1b || i+2 >= len(b) || b[i+1] != '[' {
			continue
		}
		rest := b[i+2:]
		if bytes.HasPrefix(rest, []byte("6n")) ||
			bytes.HasPrefix(rest, []byte("?6n")) ||
			bytes.HasPrefix(rest, []byte("5n")) ||
			bytes.HasPrefix(rest, []byte("c")) ||
			bytes.HasPrefix(rest, []byte("0c")) ||
			bytes.HasPrefix(rest, []byte(">c")) ||
			bytes.HasPrefix(rest, []byte(">0c")) {
			return true
		}
	}
	return false
}

// PTYTerminal keeps one local reader and terminal mode across login shells.
// Reopening the Windows console after CancelIoEx can lose the next keystrokes.
// A nil reopen runs a single session, as required for explicit commands and SDK calls.
func PTYTerminal(sess *Session, stdout io.Writer, status *ExitStatus,
	reopen func(context.Context) (*Session, error)) Terminal {
	var mu sync.Mutex
	active := sess
	var rows, cols uint16
	var tracker *terminalQueryTracker
	out := stdout
	if stdout != nil {
		tracker = &terminalQueryTracker{dst: stdout}
		out = tracker
	}
	t := Terminal{
		Write: func(p []byte) error {
			mu.Lock()
			s := active
			mu.Unlock()
			_, err := s.Write(p)
			if reopen != nil {
				// A write racing EXIT must not retire the shared keyboard reader.
				return nil
			}
			return err
		},
		Resize: func(r, c uint16) {
			mu.Lock()
			rows, cols = r, c
			s := active
			mu.Unlock()
			_ = s.Resize(r, c)
		},
		Wait: func(ctx context.Context) error {
			for {
				s := active
				err := s.forwardOutput(ctx, out, status)
				if reopen == nil {
					return err
				}
				_ = s.Close()
				if err != nil || status.Err != nil {
					return err
				}
				next, err := reopen(ctx)
				if err != nil {
					return err
				}
				// A resize during OPEN may have reached only the old PTY.
				mu.Lock()
				active = next
				_ = next.Resize(rows, cols)
				mu.Unlock()
			}
		},
	}
	if tracker != nil {
		t.LastQuery = tracker.LastQuery
	}
	return t
}

func (s *Session) forwardOutput(ctx context.Context, stdout io.Writer, status *ExitStatus) error {
	stop := context.AfterFunc(ctx, func() {
		_ = s.conn.SetWriteDeadline(time.Now())
		_ = s.Signal("HUP")
		_ = s.Close()
	})
	defer stop()
	if stdout == nil {
		stdout = io.Discard
	}
	if _, err := io.Copy(stdout, s); err != nil && ctx.Err() == nil {
		return err
	}
	*status, _ = s.Wait(context.Background())
	return ctx.Err()
}

// AttachTerminal runs one PTY session, restoring local terminal modes on return.
func AttachTerminal(ctx context.Context, sess *Session, stdin, stdout *os.File) (ExitStatus, error) {
	st := ExitStatus{ExitCode: -1}
	err := PTYTerminal(sess, stdout, &st, nil).Attach(ctx, stdin, stdout)
	return st, err
}

// AttachStreams pumps I/O between arbitrary readers/writers and a PTY Session.
func AttachStreams(ctx context.Context, sess *Session, stdin io.Reader, stdout io.Writer,
	getSize func() (cols, rows int, err error), cancelStdin func()) (ExitStatus, error) {
	st := ExitStatus{ExitCode: -1}
	var stopInput func(<-chan struct{})
	if cancelStdin != nil {
		stopInput = func(<-chan struct{}) { cancelStdin() }
	}
	err := PTYTerminal(sess, stdout, &st, nil).attachStreams(ctx, stdin, getSize, nil, stopInput)
	return st, err
}

func (t Terminal) attachStreams(ctx context.Context, stdin io.Reader,
	getSize func() (cols, rows int, err error), resizeCh <-chan os.Signal, stopInput func(<-chan struct{})) error {
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	if getSize != nil {
		var cols, rows int
		resize := func() {
			c, r, err := getSize()
			if err == nil && c > 0 && r > 0 && (c != cols || r != rows) {
				cols, rows = c, r
				t.Resize(uint16(r), uint16(c))
			}
		}
		resize()
		wg.Go(func() {
			var tick <-chan time.Time
			if resizeCh == nil {
				timer := time.NewTicker(resizePollInterval)
				defer timer.Stop()
				tick = timer.C
			}
			for {
				select {
				case <-runCtx.Done():
					return
				case <-resizeCh:
				case <-tick:
				}
				resize()
			}
		})
	}

	if stdin != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 1024)
			for runCtx.Err() == nil {
				n, err := stdin.Read(buf)
				if runCtx.Err() != nil {
					return
				}
				if n > 0 {
					if t.Quit != nil && bytes.IndexByte(buf[:n], 0x1d) >= 0 {
						t.Quit()
						return
					}
					if t.Write(buf[:n]) != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
		if stopInput != nil {
			defer func() {
				stopInput(done)
				<-done
			}()
		}
	}

	err := t.Wait(ctx)
	cancel()
	wg.Wait()
	return err
}

// InitialTerminalSize returns the current terminal dimensions, or (24, 80).
func InitialTerminalSize(stdout *os.File) (rows, cols uint16) {
	if stdout != nil && term.IsTerminal(int(stdout.Fd())) {
		if c, r, err := term.GetSize(int(stdout.Fd())); err == nil && r > 0 && c > 0 {
			return uint16(r), uint16(c)
		}
	}
	return DefaultRows, DefaultCols
}
