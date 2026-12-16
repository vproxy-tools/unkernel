// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix

package fs9p

import (
	"syscall"

	"github.com/hugelgupf/p9/linux"
)

func mapPlatformErrno(errno syscall.Errno) error {
	switch errno {
	case syscall.ENOENT:
		return linux.ENOENT
	case syscall.EACCES:
		return linux.EACCES
	case syscall.EPERM:
		return linux.EPERM
	case syscall.EEXIST:
		return linux.EEXIST
	case syscall.ENOTEMPTY:
		return linux.ENOTEMPTY
	case syscall.ENOTDIR:
		return linux.ENOTDIR
	case syscall.EISDIR:
		return linux.EISDIR
	case syscall.EINVAL:
		return linux.EINVAL
	case syscall.EROFS:
		return linux.EROFS
	case syscall.ENOSPC:
		return linux.ENOSPC
	case syscall.ELOOP:
		return linux.ELOOP
	case syscall.ENAMETOOLONG:
		return linux.ENAMETOOLONG
	case syscall.EXDEV:
		return linux.EXDEV
	case syscall.EBUSY:
		return linux.EBUSY
	case syscall.EMLINK:
		return linux.EMLINK
	}
	return linux.EIO
}
