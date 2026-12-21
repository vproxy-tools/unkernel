// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build windows

package kwtty

import (
	"context"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// Attach enables VT output and polls the console window for size changes.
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

	if !isInTTY {
		t.Quit = nil
	}
	// A redirected pipe may still be open on VM exit. Cancellation can
	// race the gap between checking the context and entering ReadFile.
	return t.attachStreams(ctx, stdin, getSize, nil, func(done <-chan struct{}) {
		for {
			_ = windows.CancelIoEx(windows.Handle(inFd), nil)
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	})
}
