// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

/*
#include <mach/mach.h>
#include <stdint.h>

extern void uk_ios_snapshot(uint64_t *values);

static int sample(uint64_t *v, uintptr_t previous) {
    uk_ios_snapshot(v);
    uintptr_t base = v[0] ? v[0] : previous;
    struct task_vm_info info;
    mach_msg_type_number_t n = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &n))
        return -1;
    v[6] = info.phys_footprint;
    vm_address_t addr = 0;
    for (;;) {
        vm_size_t size;
        vm_region_basic_info_data_64_t region;
        mach_port_t owner = MACH_PORT_NULL;
        n = VM_REGION_BASIC_INFO_COUNT_64;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&region, &n, &owner);
        if (owner)
            mach_port_deallocate(mach_task_self(), owner);
        if (kr == KERN_INVALID_ADDRESS)
            return 0;
        if (kr || !size || size > UINTPTR_MAX - addr)
            return -1;
        v[7]++;
        if (addr < base + (1ULL<<32) && addr + size > base)
            v[8]++;
        addr += size;
    }
}
*/
import "C"

import (
	"context"
	"fmt"
	"time"
	uk "unkernel-host"
)

func sample(vm *uk.VM, phase string, round int, previous uintptr) ([9]C.uint64_t, error) {
	var v [9]C.uint64_t
	if C.sample(&v[0], C.uintptr_t(previous)) != 0 {
		return v, fmt.Errorf("mach sample failed")
	}
	stats := vm.BlockStats()
	fmt.Printf("SAMPLE %s round=%d arena=%#x cpus=%d views=%d batches=%d bytes=%d report_ns=%d footprint=%d mappings=%d arena_maps=%d io=%d io_views=%d\n",
		phase, round, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], stats.InFlight, stats.Views)
	if phase == "closed" {
		if v[0] != 0 || v[1] != 0 || v[2] != 0 || stats.InFlight != 0 || stats.Views != 0 {
			return v, fmt.Errorf("leak after shutdown")
		}
	} else if v[0] == 0 || v[1] != 2 || v[8] == 0 {
		return v, fmt.Errorf("missing VM or CPU")
	}
	return v, nil
}

const mixedWork = "set -e; /run/kw-lower/pressure scatter 1 & p=$!; cd /data; " +
	"dd if=/dev/urandom of=work bs=64K count=32; sha256sum work >sum; " +
	"cp work other; sync; cmp work other; sha256sum -c sum; wait $p; busybox ping -c 1 -W 2 10.0.2.2"

func exercise(ctx context.Context, cfg uk.Config, mode string, round int) error {
	fmt.Printf("VM ram=%d cpus=%d mode=%s round=%d reporting=%t\n", cfg.MemoryMiB, cfg.CPUs, mode, round, !cfg.DisablePageReporting)
	vm, err := uk.Start(ctx, cfg)
	if err != nil {
		return err
	}
	defer vm.Close()
	s, err := openShell(ctx, vm)
	if err != nil {
		return err
	}
	defer s.Close()
	if err = s.command("uname -m\n", "aarch64"); err != nil {
		return err
	}
	start := time.Now()
	if mode == "cycles" {
		// Same amount of guest work in each sample, without boot and shutdown.
		if err = run(ctx, vm, "dd if=/dev/zero bs=1M count=32 | sha256sum", "83ee47245398adee79bd"); err != nil {
			return err
		}
		fmt.Printf("RATE enabled=%t mib_per_sec=%.3f\n", !cfg.DisablePageReporting, 32/time.Since(start).Seconds())
		if err = run(ctx, vm, "echo cycle >/data/cycle; sync; cat /data/cycle; sleep 2", "cycle"); err != nil {
			return err
		}
	} else {
		for i := 1; ; i++ {
			step, cancel := context.WithTimeout(ctx, 65*time.Second)
			err = run(step, vm, mixedWork, "MEMORY_OK", "work: OK", "1 packets received")
			cancel()
			if err != nil {
				return err
			}
			if _, err = sample(vm, "live", i, 0); err != nil {
				return err
			}
			elapsed := time.Since(start)
			fmt.Printf("MIXED iteration=%d seconds=%.2f\n", i, elapsed.Seconds())
			if mode == "trial" || elapsed >= 30*time.Minute {
				break
			}
		}
	}
	before, err := sample(vm, "before", round, 0)
	if err != nil {
		return err
	}
	if (before[3] == 0) != cfg.DisablePageReporting {
		return fmt.Errorf("report configuration mismatch")
	}
	s.Close()
	if err = shutdown(vm); err != nil {
		return err
	}
	_, err = sample(vm, "closed", round, uintptr(before[0]))
	return err
}

func endurance(cfg uk.Config, mode string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 36*time.Minute)
	defer cancel()
	rounds := 1
	if mode == "cycles" {
		rounds = 20
	}
	for i := 1; i <= rounds; i++ {
		cfg.DisablePageReporting = mode == "cycles" && i%2 == 0
		if err := exercise(ctx, cfg, mode, i); err != nil {
			return err
		}
	}
	fmt.Println("PASS", mode)
	return nil
}
