// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build windows

package kwtty

import (
	"context"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

func isReadAborted(err error) bool {
	return err == syscall.ERROR_OPERATION_ABORTED
}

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
