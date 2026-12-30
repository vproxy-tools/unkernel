// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"unkernel-host/internal/abi"
)

// DPDKConfig describes a Linux SMP topology. Workers are guest CPU IDs.
// CPUMap lists host CPU IDs in vCPU order and defaults to the identity map.
// Ports accepts ring:pair0 and optionally ring:pair1 in that order. Each
// can specify its own list, e.g. "ring:pair1,workers=2,4-5". A bare port
// inherits Workers. rx-workers= and tx-workers= override the per-port
// default independently. Workers, if given, must equal the union.
type DPDKConfig struct {
	Workers string
	CPUMap  string
	Ports   []string
	DMA     string
}

func cpuList(s string, limit int) ([]int, error) {
	var ids []int
	seen := make(map[int]bool)
	for _, interval := range strings.Split(s, ",") {
		first, last, span := strings.Cut(interval, "-")
		if !span {
			last = first
		}
		a, err1 := strconv.Atoi(first)
		b, err2 := strconv.Atoi(last)
		if err1 != nil || err2 != nil || a < 0 || b < a || b >= limit {
			return nil, fmt.Errorf("invalid CPU range %q (limit %d)", interval, limit)
		}
		for i := a; i <= b; i++ {
			if seen[i] {
				return nil, fmt.Errorf("duplicate CPU %d in %q", i, s)
			}
			seen[i] = true
			ids = append(ids, i)
		}
	}
	return ids, nil
}

func workerMask(list string, n uint32) (uint64, error) {
	ids, err := cpuList(list, int(n))
	if err != nil {
		return 0, err
	}
	var mask uint64
	for _, cpu := range ids {
		if cpu == 0 {
			return 0, fmt.Errorf("DPDK cannot reserve guest CPU 0")
		}
		mask |= 1 << cpu
	}
	return mask, nil
}

// Commas also separate CPU ranges. Start a new field only at key=value.
func portMasks(options string, n uint32, fallback uint64) (rx, tx uint64, err error) {
	seenDefault := false
	for {
		key, list, ok := strings.Cut(options, "=")
		if !ok {
			return 0, 0, fmt.Errorf("invalid DPDK port options %q", options)
		}
		options = ""
		if eq := strings.IndexByte(list, '='); eq >= 0 {
			comma := strings.LastIndexByte(list[:eq], ',')
			if comma < 0 {
				return 0, 0, fmt.Errorf("invalid worker list %q", list)
			}
			options, list = list[comma+1:], list[:comma]
		}
		mask, err := workerMask(list, n)
		if err != nil {
			return 0, 0, err
		}
		switch {
		case key == "workers" && !seenDefault:
			fallback, seenDefault = mask, true
		case key == "rx-workers" && rx == 0:
			rx = mask
		case key == "tx-workers" && tx == 0:
			tx = mask
		default:
			return 0, 0, fmt.Errorf("unknown or duplicate DPDK port option %q", key)
		}
		if options == "" {
			break
		}
	}
	if rx == 0 {
		rx = fallback
	}
	if tx == 0 {
		tx = fallback
	}
	return rx, tx, nil
}

func (d *DPDKConfig) boot(n uint32, cmd *string) (*abi.DPDKConfig, error) {
	if d == nil {
		return nil, nil
	}
	var cfg abi.DPDKConfig
	if runtime.GOOS != "linux" || n < 2 || int(n) > len(cfg.HostCPU) {
		return nil, fmt.Errorf("DPDK requires Linux SMP with 2–16 vCPUs")
	}
	if len(d.Ports) < 1 || len(d.Ports) > 2 {
		return nil, fmt.Errorf("DPDK requires one or two ring ports")
	}
	var global uint64
	if d.Workers != "" {
		mask, err := workerMask(d.Workers, n)
		if err != nil {
			return nil, fmt.Errorf("DPDK workers: %w", err)
		}
		global = mask
	}
	for i, port := range d.Ports {
		name, options, explicit := strings.Cut(port, ",")
		if name != fmt.Sprintf("ring:pair%d", i) {
			return nil, fmt.Errorf("expected ring:pair%d, got %q", i, port)
		}
		rx, tx := global, global
		if explicit {
			var err error
			rx, tx, err = portMasks(options, n, global)
			if err != nil {
				return nil, fmt.Errorf("%s workers: %w", name, err)
			}
		}
		if rx == 0 || tx == 0 {
			return nil, fmt.Errorf("%s needs RX and TX workers or a shared worker list", name)
		}
		cfg.RXWorkers[i], cfg.TXWorkers[i] = rx, tx
		cfg.PortWorkers[i] = rx | tx
		cfg.Workers |= rx | tx
	}
	if global != 0 && cfg.Workers != global {
		return nil, fmt.Errorf("--dpdk-workers must equal the union of port worker sets")
	}
	cfg.Ports = uint32(len(d.Ports))
	switch d.DMA {
	case "", "auto":
	case "pool":
		cfg.DMA = 1
	case "full":
		cfg.DMA = 2
	default:
		return nil, fmt.Errorf("invalid DPDK DMA mode %q", d.DMA)
	}
	for i := range n {
		cfg.HostCPU[i] = uint16(i)
	}
	if d.CPUMap != "" {
		mapping, err := cpuList(d.CPUMap, 1024)
		if err != nil {
			return nil, fmt.Errorf("DPDK CPU map: %w", err)
		}
		if len(mapping) != int(n) {
			return nil, fmt.Errorf("DPDK CPU map must specify %d CPUs", n)
		}
		for i, host := range mapping {
			cfg.HostCPU[i] = uint16(host)
		}
	}
	for _, arg := range strings.Fields(*cmd) {
		key, _, _ := strings.Cut(arg, "=")
		switch key {
		case "isolcpus", "maxcpus", "nr_cpus", "nosmp", "nohz_full":
			return nil, fmt.Errorf("DPDK conflicts with kernel option %q", arg)
		}
	}
	var isolated []string
	for i := range n {
		if cfg.Workers&(1<<i) != 0 {
			isolated = append(isolated, strconv.Itoa(int(i)))
		}
	}
	*cmd = "isolcpus=domain," + strings.Join(isolated, ",") + " " + *cmd
	return &cfg, nil
}
