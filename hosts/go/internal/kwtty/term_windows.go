// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build windows

package kwtty

import (
	"context"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

const resizePollInterval = 150 * time.Millisecond

// AttachTerminal binds a live PTY Session to local stdin/stdout on Windows:
// - Puts stdin into raw mode (if it is a console) with guaranteed defer term.Restore
// - Enables Windows VT output processing so ANSI colors/editing render properly
// - Polls term.GetSize every 150ms and sends RESIZE frames on changes
// - Cancels pending console reads via CancelIoEx when session exits or ctx cancels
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

	if isOutTTY {
		outH := windows.Handle(stdout.Fd())
		var origOutMode uint32
		if err := windows.GetConsoleMode(outH, &origOutMode); err == nil {
			_ = windows.SetConsoleMode(outH, origOutMode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
			defer func() {
				_ = windows.SetConsoleMode(outH, origOutMode)
			}()
		}
	}

	var getSize func() (int, int, error)
	if isOutTTY {
		getSize = func() (int, int, error) {
			return term.GetSize(outFd)
		}
	}

	cancelStdin := func() {
		if isInTTY {
			_ = windows.CancelIoEx(windows.Handle(stdin.Fd()), nil)
		}
	}

	return AttachStreams(ctx, sess, stdin, stdout, getSize, cancelStdin)
}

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
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup

	// 1. Periodic window size polling (Windows has no SIGWINCH).
	if getSize != nil {
		lastCols, lastRows, err := getSize()
		if err == nil && lastCols > 0 && lastRows > 0 {
			_ = sess.Resize(uint16(lastRows), uint16(lastCols))
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(resizePollInterval)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-sess.Done():
					return
				case <-ticker.C:
					c, r, err := getSize()
					if err == nil && c > 0 && r > 0 && (c != lastCols || r != lastRows) {
						lastCols, lastRows = c, r
						_ = sess.Resize(uint16(r), uint16(c))
					}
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
					if err == syscall.ERROR_OPERATION_ABORTED {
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

// InitialTerminalSize returns the current Windows console dimensions, or (24, 80).
func InitialTerminalSize(stdout *os.File) (rows, cols uint16) {
	if stdout != nil && term.IsTerminal(int(stdout.Fd())) {
		if c, r, err := term.GetSize(int(stdout.Fd())); err == nil && r > 0 && c > 0 {
			return uint16(r), uint16(c)
		}
	}
	return DefaultRows, DefaultCols
}
