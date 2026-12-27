// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"unkernel-host/internal/kwtty"
	"unkernel-host/internal/vsock"
)

// The initial process dials the host so launching it never requires a tty
// daemon. After accept it uses the same streams and framing as exec.
type stdioServer struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func startStdioServer(vh *vsock.Host, cfg Config) (*stdioServer, error) {
	ln, err := vh.Listen(1023)
	if err != nil {
		return nil, fmt.Errorf("unkernel: listen for init stdio: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &stdioServer{cancel: cancel, done: make(chan struct{})}
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		defer close(s.done)
		defer stop()
		conn, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			s.err = err
			return
		}
		if cfg.Stdio == "pipes" {
			if cfg.Stdout == nil {
				cfg.Stdout = io.Discard
			}
			if cfg.Stderr == nil {
				cfg.Stderr = io.Discard
			}
			_, s.err = kwtty.ExecConn(ctx, conn, kwtty.ExecOptions{}, cfg.Stdin, cfg.Stdout, cfg.Stderr)
			return
		}
		pty, err := kwtty.OpenPTYConn(ctx, conn, kwtty.PTYOptions{Rows: cfg.ConsoleRows, Cols: cfg.ConsoleCols})
		if err != nil {
			s.err = err
			return
		}
		defer pty.Close()
		in, okIn := cfg.Stdin.(*os.File)
		out, okOut := cfg.Stdout.(*os.File)
		var status kwtty.ExitStatus
		if okIn && okOut {
			status, s.err = kwtty.AttachTerminal(ctx, pty, in, out)
		} else {
			status, s.err = kwtty.AttachStreams(ctx, pty, cfg.Stdin, cfg.Stdout, nil, nil)
		}
		if s.err == nil {
			s.err = status.Err
		}
	}()
	return s, nil
}

func (s *stdioServer) Close() { s.cancel() }

func (s *stdioServer) drain(ctx context.Context, reason ExitReason) error {
	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-s.done:
		// A panic can halt the guest before kwtty sends EXIT. Wait closes
		// vsock after the halt, so the reader may exhaust the buffered
		// output and report that local close. Keep the panic exit status.
		if reason == ExitPanic && errors.Is(s.err, vsock.ErrClosed) {
			return nil
		}
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		s.Close()
		return errors.New("unkernel: timed out draining init stdio")
	}
}
