// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package kwtty

import (
	"context"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// pollableFileReader wraps an *os.File using unix.Poll with a cancel pipe so
// blocking stdin reads exit immediately on session close or ctx cancellation
// without altering stdin's O_NONBLOCK state or leaking goroutines.
type pollableFileReader struct {
	fd        int
	cancelR   *os.File
	cancelW   *os.File
	closeOnce sync.Once
}

func newPollableFileReader(f *os.File) (*pollableFileReader, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	return &pollableFileReader{
		fd:      int(f.Fd()),
		cancelR: r,
		cancelW: w,
	}, nil
}

func (p *pollableFileReader) Read(buf []byte) (int, error) {
	fds := []unix.PollFd{
		{Fd: int32(p.fd), Events: unix.POLLIN},
		{Fd: int32(p.cancelR.Fd()), Events: unix.POLLIN},
	}
	for {
		_, err := unix.Poll(fds, -1)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if fds[1].Revents != 0 {
			return 0, io.EOF
		}
		if fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0 {
			n, rerr := unix.Read(p.fd, buf)
			if rerr == unix.EINTR {
				continue
			}
			if n == 0 && rerr == nil {
				return 0, io.EOF
			}
			return n, rerr
		}
	}
}

func (p *pollableFileReader) Cancel() {
	p.closeOnce.Do(func() {
		_ = p.cancelW.Close()
	})
}

func (p *pollableFileReader) Cleanup() {
	p.Cancel()
	_ = p.cancelR.Close()
}

// drainTerminalReplies consumes any pending or in-flight terminal emulator
// replies (such as ESC[row;colR in response to busybox ash's ESC[6n cursor
// position query emitted right before poweroff) while stdin is still in raw
// mode, preventing them from leaking into the host shell prompt after exit.
func drainTerminalReplies(fd int, lastQuery func() time.Time) {
	recentQuery := false
	if lastQuery != nil {
		if ts := lastQuery(); !ts.IsZero() && time.Since(ts) < 250*time.Millisecond {
			recentQuery = true
		}
	}
	start := time.Now()
	maxEnd := start.Add(250 * time.Millisecond)
	deadline := start
	if recentQuery {
		deadline = start.Add(120 * time.Millisecond)
	}
	var buf [256]byte
	for {
		timeoutMs := 0
		if rem := time.Until(deadline); rem > 0 {
			timeoutMs = int(rem.Milliseconds())
			if timeoutMs == 0 {
				timeoutMs = 1
			}
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, timeoutMs)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 || fds[0].Revents&unix.POLLIN == 0 {
			break
		}
		r, rerr := unix.Read(fd, buf[:])
		if rerr == unix.EINTR {
			continue
		}
		if r <= 0 {
			break
		}
		next := time.Now().Add(35 * time.Millisecond)
		if next.After(maxEnd) {
			next = maxEnd
		}
		deadline = next
	}
}

// Attach tracks SIGWINCH and wakes blocked reads via a cancellation pipe.
func (t Terminal) Attach(ctx context.Context, stdin, stdout *os.File) error {
	inFd := int(stdin.Fd())
	outFd := int(stdout.Fd())

	isInTTY := term.IsTerminal(inFd)
	isOutTTY := term.IsTerminal(outFd)

	if isInTTY {
		oldState, err := term.MakeRaw(inFd)
		if err != nil {
			return err
		}
		defer func() {
			drainTerminalReplies(inFd, t.LastQuery)
			_ = term.Restore(inFd, oldState)
		}()
	}

	if !isInTTY {
		t.Quit = nil
	}
	var getSize func() (int, int, error)
	var resizeCh chan os.Signal
	if isOutTTY {
		getSize = func() (int, int, error) { return term.GetSize(outFd) }
		resizeCh = make(chan os.Signal, 1)
		signal.Notify(resizeCh, syscall.SIGWINCH)
		defer signal.Stop(resizeCh)
	}

	reader, err := newPollableFileReader(stdin)
	if err != nil {
		return err
	}
	defer reader.Cleanup()
	return t.attachStreams(ctx, reader, getSize, resizeCh, func(<-chan struct{}) { reader.Cancel() })
}
