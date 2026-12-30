// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// LaunchDPDK restricts the CLI before Go creates its worker threads.
// Call only from the executable entry point. An embedding SDK caller
// supplies an equivalent launch mask without changing the process here.
func (d *DPDKConfig) LaunchDPDK(n uint32, goCPUs string) error {
	var cmd string
	cfg, err := d.boot(n, &cmd)
	if err != nil {
		return err
	}
	var target unix.CPUSet
	for i := range n {
		if cfg.Workers&(1<<i) == 0 {
			target.Set(int(cfg.HostCPU[i]))
		}
	}
	if goCPUs != "" {
		ids, err := cpuList(goCPUs, 1024)
		if err != nil {
			return err
		}
		var subset unix.CPUSet
		for _, cpu := range ids {
			if !target.IsSet(cpu) {
				return fmt.Errorf("Go CPU %d is outside the management set", cpu)
			}
			subset.Set(cpu)
		}
		target = subset
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var allowed unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		return err
	}
	const marker = "UK_DPDK_LAUNCHED"
	if os.Getenv(marker) == "1" {
		os.Unsetenv(marker)
		if allowed != target {
			return fmt.Errorf("DPDK launch affinity mismatch")
		}
		runtime.GOMAXPROCS(target.Count())
		return nil
	}
	for _, cpu := range cfg.HostCPU[:n] {
		if !allowed.IsSet(int(cpu)) {
			return fmt.Errorf("DPDK host CPU %d unavailable in current affinity", cpu)
		}
	}
	if err := unix.SchedSetaffinity(0, &target); err != nil {
		return fmt.Errorf("DPDK launch affinity: %w", err)
	}
	defer unix.SchedSetaffinity(0, &allowed)
	env := append(os.Environ(), marker+"=1", "GOMAXPROCS="+strconv.Itoa(target.Count()))
	return syscall.Exec("/proc/self/exe", os.Args, env)
}
