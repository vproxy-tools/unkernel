// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build !unix || !cgo

package nat

import "net"

func lookupIPv4Fallback(string) ([]net.IP, bool) {
	return nil, false
}
