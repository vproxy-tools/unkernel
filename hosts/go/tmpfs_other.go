// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build !linux || !cgo

package unkernel

import "errors"

func (*temporaryRoot) open(uint64) error {
	return errors.New("host tmpfs requires the Linux native runtime")
}
