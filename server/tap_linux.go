// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	tunDevice  = "/dev/net/tun"
	tunSetIFF  = 0x400454ca
	iffTap     = 0x0002
	iffNoPI    = 0x1000
	ifNameSize = 16
)

type ifReq struct {
	Name  [ifNameSize]byte
	Flags uint16
	_     [22]byte
}

type tapDevice struct {
	file *os.File
	name string
	mtu  int
}

func openTAP(name string, ipCIDR string, ip6CIDR string, mtu int) (*tapDevice, error) {
	if len(name) >= ifNameSize {
		return nil, fmt.Errorf("tap name %q exceeds %d chars", name, ifNameSize-1)
	}
	fd, err := syscall.Open(tunDevice, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w (root/CAP_NET_ADMIN required)", tunDevice, err)
	}

	var req ifReq
	copy(req.Name[:], name)
	req.Flags = iffTap | iffNoPI

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(tunSetIFF), uintptr(unsafe.Pointer(&req))); errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("ioctl TUNSETIFF %q: %w", name, errno)
	}

	actualName := strings.TrimRight(string(req.Name[:]), "\x00")
	file := os.NewFile(uintptr(fd), tunDevice)
	tap := &tapDevice{file: file, name: actualName, mtu: mtu}

	if err := configureTAP(actualName, ipCIDR, ip6CIDR, mtu); err != nil {
		file.Close()
		return nil, err
	}
	return tap, nil
}

func configureTAP(name, ipCIDR, ip6CIDR string, mtu int) error {
	if mtu > 0 {
		if err := runIP("link", "set", "dev", name, "mtu", strconv.Itoa(mtu)); err != nil {
			return fmt.Errorf("set mtu on %s: %w", name, err)
		}
	}
	if err := runIP("link", "set", "dev", name, "up"); err != nil {
		return fmt.Errorf("bring up %s: %w", name, err)
	}
	if ipCIDR != "" {
		if err := runIP("addr", "replace", ipCIDR, "dev", name); err != nil {
			return fmt.Errorf("assign %s to %s: %w", ipCIDR, name, err)
		}
	}
	if ip6CIDR != "" {
		if err := runIP("-6", "addr", "replace", ip6CIDR, "dev", name); err != nil {
			return fmt.Errorf("assign %s to %s: %w", ip6CIDR, name, err)
		}
	}
	return nil
}

func runIP(args ...string) error {
	cmd := exec.Command("ip", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (t *tapDevice) Name() string            { return t.name }
func (t *tapDevice) Read(b []byte) (int, error)  { return t.file.Read(b) }
func (t *tapDevice) Write(b []byte) (int, error) { return t.file.Write(b) }
func (t *tapDevice) Close() error            { return t.file.Close() }
