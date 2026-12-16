// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package kwtty

import (
	"context"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/term"
)

const resizePollInterval = 150 * time.Millisecond

// AttachStreams pumps I/O between arbitrary readers/writers and a PTY Session,
// optionally polling getSize for resize notifications. Exported for cross-platform
// unit testing of resize polling and cancellation cleanup.
func AttachStreams(
	ctx context.Context,
	sess *Session,
	stdin io.Reader,
	stdout io.Writer,
	getSize func() (cols, rows int, err error),
	cancelStdin func(),
) (ExitStatus, error) {
	return attachStreamsWithResize(ctx, sess, stdin, stdout, getSize, nil, cancelStdin)
}

func attachStreamsWithResize(
	ctx context.Context,
	sess *Session,
	stdin io.Reader,
	stdout io.Writer,
	getSize func() (cols, rows int, err error),
	resizeCh <-chan struct{},
	cancelStdin func(),
) (ExitStatus, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup

	// 1. Window size notifications (event-driven via resizeCh on Unix, or periodic polling on Windows/tests).
	if getSize != nil {
		lastCols, lastRows, err := getSize()
		if err == nil && lastCols > 0 && lastRows > 0 {
			_ = sess.Resize(uint16(lastRows), uint16(lastCols))
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			checkResize := func() {
				c, r, err := getSize()
				if err == nil && c > 0 && r > 0 && (c != lastCols || r != lastRows) {
					lastCols, lastRows = c, r
					_ = sess.Resize(uint16(r), uint16(c))
				}
			}
			if resizeCh != nil {
				for {
					select {
					case <-runCtx.Done():
						return
					case <-sess.Done():
						return
					case <-resizeCh:
						checkResize()
					}
				}
			}
			ticker := time.NewTicker(resizePollInterval)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-sess.Done():
					return
				case <-ticker.C:
					checkResize()
				}
			}
		}()
	}

	// 2. Output pump: guest PTY -> stdout.
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, 4096)
		for {
			n, err := sess.Read(buf)
			if n > 0 && stdout != nil {
				_, _ = stdout.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	// 3. Input pump: stdin -> guest PTY.
	inDone := make(chan struct{})
	if stdin != nil {
		go func() {
			defer close(inDone)
			buf := make([]byte, 1024)
			for {
				n, err := stdin.Read(buf)
				if n > 0 {
					if _, werr := sess.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					if isReadAborted(err) {
						return
					}
					return
				}
				select {
				case <-runCtx.Done():
					return
				case <-sess.Done():
					return
				default:
				}
			}
		}()
	} else {
		close(inDone)
	}

	// Wait for session exit or context cancellation.
	var waitErr error
	select {
	case <-sess.Done():
	case <-ctx.Done():
		waitErr = ctx.Err()
		_ = sess.Signal("HUP")
		_ = sess.Close()
	}

	cancel()
	if cancelStdin != nil {
		cancelStdin()
	}
	<-outDone
	wg.Wait()
	if cancelStdin != nil || stdin == nil {
		<-inDone
	}

	st, _ := sess.Wait(context.Background())
	if waitErr != nil {
		return st, waitErr
	}
	return st, nil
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
