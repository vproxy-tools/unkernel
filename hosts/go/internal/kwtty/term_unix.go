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
