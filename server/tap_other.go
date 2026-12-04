// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build !linux

package main

import "fmt"

type tapDevice struct{}

func openTAP(name string, ipCIDR string, ip6CIDR string, mtu int) (*tapDevice, error) {
	return nil, fmt.Errorf("Linux TAP device (/dev/net/tun) is only supported on Linux (run this server on Linux or inside WSL2)")
}

func (t *tapDevice) Name() string            { return "" }
func (t *tapDevice) Read(b []byte) (int, error)  { return 0, fmt.Errorf("unsupported") }
func (t *tapDevice) Write(b []byte) (int, error) { return 0, fmt.Errorf("unsupported") }
func (t *tapDevice) Close() error            { return nil }
