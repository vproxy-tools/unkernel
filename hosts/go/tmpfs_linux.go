// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#include "uk_native.h"
*/
import "C"

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func (t *temporaryRoot) open(mib uint64) error {
	control, err := unix.Open("/proc/unkernel", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(control)
	fd, _, rc := unix.Syscall(unix.SYS_IOCTL, uintptr(control), C.UKN_TMPFS, uintptr(mib))
	if rc == 0 {
		t.path = fmt.Sprintf("/proc/self/fd/%d", fd)
		t.dir = os.NewFile(fd, t.path)
		return nil
	}
	// A nested runtime delegates sessions only. Use a private subtree of
	// the parent's temporary filesystem and share its allocation limit.
	if rc == unix.ENOTTY || rc == unix.EOPNOTSUPP {
		var st unix.Statfs_t
		if unix.Statfs("/tmp", &st) == nil && st.Type == unix.TMPFS_MAGIC && st.Flags&unix.ST_NOEXEC == 0 {
			t.path, err = os.MkdirTemp("/tmp", "unkernel-tmp-*")
			return err
		}
	}
	return rc
}
