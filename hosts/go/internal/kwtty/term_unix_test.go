// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package kwtty

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTerminalQueryTrackerSplitWrites(t *testing.T) {
	var out bytes.Buffer
	tr := &terminalQueryTracker{dst: &out}
	if _, err := tr.Write([]byte("plain prompt ")); err != nil {
		t.Fatal(err)
	}
	if !tr.LastQuery().IsZero() {
		t.Fatalf("unexpected query timestamp on plain output: %v", tr.LastQuery())
	}
	// Split ESC[6n across two writes.
	if _, err := tr.Write([]byte("prompt \x1b[")); err != nil {
		t.Fatal(err)
	}
	if !tr.LastQuery().IsZero() {
		t.Fatalf("unexpected query timestamp before terminator: %v", tr.LastQuery())
	}
	if _, err := tr.Write([]byte("6n")); err != nil {
		t.Fatal(err)
	}
	if tr.LastQuery().IsZero() {
		t.Fatal("expected query timestamp after split ESC[6n")
	}
}

func TestAttachDrainsLateDSRReply(t *testing.T) {
	// Open a real Unix PTY pair to simulate a host terminal emulator replying
	// to busybox ash's ESC[6n right as the VM halts.
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("cannot open /dev/ptmx: %v", err)
	}
	defer master.Close()

	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("TIOCSPTLCK failed: %v", err)
	}
	ptyNo, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Skipf("TIOCGPTN failed: %v", err)
	}
	slavePath := "/dev/pts/" + itoa(ptyNo)
	slave, err := os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open %s: %v", slavePath, err)
	}
	defer slave.Close()

	tracker := &terminalQueryTracker{dst: slave}
	termObj := Terminal{
		Write:  func([]byte) error { return nil },
		Resize: func(uint16, uint16) {},
		Wait: func(context.Context) error {
			// Emit ESC[6n right before exiting, mimicking ash after poweroff.
			_, _ = tracker.Write([]byte("~ \x1b[6n"))
			go func() {
				time.Sleep(15 * time.Millisecond)
				_, _ = master.Write([]byte("\x1b[7;13R"))
			}()
			return nil
		},
		LastQuery: tracker.LastQuery,
	}

	if err := termObj.Attach(context.Background(), slave, slave); err != nil {
		t.Fatalf("Attach failed: %v", err)
	}

	// Verify zero leaked DSR bytes remain unread on slave stdin.
	fds := []unix.PollFd{{Fd: int32(slave.Fd()), Events: unix.POLLIN}}
	deadline := time.Now().Add(40 * time.Millisecond)
	n, err := unix.Poll(fds, 40)
	for err == unix.EINTR {
		// A signal need not imply input. Preserve the original observation window.
		left := time.Until(deadline)
		n, err = unix.Poll(fds, max(0, int((left+time.Millisecond-1)/time.Millisecond)))
	}
	if err != nil {
		t.Fatalf("poll slave: %v", err)
	}
	if n != 0 {
		var leaked [64]byte
		r, _ := unix.Read(int(slave.Fd()), leaked[:])
		t.Fatalf("leaked %d bytes on slave stdin after Attach: %q", r, leaked[:r])
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
