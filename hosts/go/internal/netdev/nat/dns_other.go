// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build !unix

package nat

import "net"

func newDNSResolver() *net.Resolver {
	return net.DefaultResolver
}
