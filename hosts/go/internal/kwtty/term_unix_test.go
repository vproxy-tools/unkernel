// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package kwtty

import (
	"bytes"
	"testing"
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
