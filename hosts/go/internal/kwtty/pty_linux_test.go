// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package kwtty

import (
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func slaveName(t *testing.T, master *os.File) string {
	t.Helper()
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("TIOCSPTLCK failed: %v", err)
	}
	ptyNo, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("TIOCGPTN failed: %v", err)
	}
	return "/dev/pts/" + strconv.Itoa(ptyNo)
}
