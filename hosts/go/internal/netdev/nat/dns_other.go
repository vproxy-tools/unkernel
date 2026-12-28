// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build !unix || ios

package nat

import "net"

func newDNSResolver() *net.Resolver {
	// iOS exposes the active DNS configuration through the system resolver,
	// not /etc/resolv.conf. Use the cgo resolver built into the app.
	return net.DefaultResolver
}
