// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build !linux

package unkernel

import "errors"

func (*DPDKConfig) LaunchDPDK(uint32, string) error {
	return errors.New("DPDK requires Linux SMP")
}
