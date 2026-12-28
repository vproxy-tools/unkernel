// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package kwtty

import (
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func slaveName(t *testing.T, master *os.File) string {
	t.Helper()
	for _, op := range []uint{unix.TIOCPTYGRANT, unix.TIOCPTYUNLK} {
		if err := unix.IoctlSetInt(int(master.Fd()), op, 0); err != nil {
			t.Fatal(err)
		}
	}
	var name [128]byte
	if _, _, err := unix.Syscall(unix.SYS_IOCTL, master.Fd(), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); err != 0 {
		t.Fatal(err)
	}
	return unix.ByteSliceToString(name[:])
}
