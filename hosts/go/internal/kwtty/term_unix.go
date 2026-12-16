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

func isReadAborted(err error) bool {
	return err == syscall.EINTR || err == io.EOF
}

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

// AttachTerminal binds a live PTY Session to local stdin/stdout on Unix/Linux/macOS:
// - Puts stdin into raw mode (if it is a TTY) with guaranteed defer term.Restore
// - Listens for SIGWINCH and sends RESIZE frames immediately on changes
// - Cancels pending stdin reads cleanly via a poll wakeup pipe on exit or ctx cancel
func AttachTerminal(ctx context.Context, sess *Session, stdin *os.File, stdout *os.File) (ExitStatus, error) {
	inFd := int(stdin.Fd())
	outFd := int(stdout.Fd())

	isInTTY := term.IsTerminal(inFd)
	isOutTTY := term.IsTerminal(outFd)

	if isInTTY {
		oldState, err := term.MakeRaw(inFd)
		if err != nil {
			return ExitStatus{ExitCode: -1}, err
		}
		defer func() {
			_ = term.Restore(inFd, oldState)
		}()
	}

	var getSize func() (int, int, error)
	var resizeCh chan struct{}
	if isOutTTY {
		getSize = func() (int, int, error) {
			return term.GetSize(outFd)
		}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGWINCH)
		resizeCh = make(chan struct{}, 1)
		stopSig := make(chan struct{})
		sigDone := make(chan struct{})
		go func() {
			defer close(sigDone)
			for {
				select {
				case <-sigCh:
					select {
					case resizeCh <- struct{}{}:
					default:
					}
				case <-stopSig:
					return
				}
			}
		}()
		defer func() {
			signal.Stop(sigCh)
			close(stopSig)
			<-sigDone
		}()
	}

	var reader io.Reader = stdin
	var cancelStdin func()
	if stdin != nil {
		if pr, err := newPollableFileReader(stdin); err == nil {
			defer pr.Cleanup()
			reader = pr
			cancelStdin = pr.Cancel
		}
	}

	return attachStreamsWithResize(ctx, sess, reader, stdout, getSize, resizeCh, cancelStdin)
}
