// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build windows

package fs9p

import (
	"syscall"

	"github.com/hugelgupf/p9/linux"
)

func mapPlatformErrno(errno syscall.Errno) error {
	switch errno {
	case 2, 3: // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
		return linux.ENOENT
	case 5: // ERROR_ACCESS_DENIED
		return linux.EACCES
	case 80, 183: // ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
		return linux.EEXIST
	case 145: // ERROR_DIR_NOT_EMPTY
		return linux.ENOTEMPTY
	case 267: // ERROR_DIRECTORY
		return linux.ENOTDIR
	case 1314: // ERROR_PRIVILEGE_NOT_HELD (Windows symlink privilege)
		return linux.EPERM
	}
	return linux.EIO
}
