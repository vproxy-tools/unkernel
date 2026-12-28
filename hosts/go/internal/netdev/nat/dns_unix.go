// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix && !ios

package nat

import (
	"context"
	"net"
	"sync/atomic"
)

// newDNSResolver returns a pure-Go single-attempt resolver on Unix so a guest
// DNS query never triggers cgo getaddrinfo thread storms or multi-attempt
// retry amplification across nested NAT layers. Retries belong to the guest.
func newDNSResolver() *net.Resolver {
	var dialed atomic.Bool
	var d net.Dialer
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if !dialed.CompareAndSwap(false, true) {
				return nil, context.DeadlineExceeded
			}
			return d.DialContext(ctx, network, address)
		},
	}
}
