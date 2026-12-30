// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build uk_dpdk_trace

package unkernel

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"unkernel-host/internal/abi"
)

func TestDPDKIsolation(t *testing.T) {
	n, err := strconv.Atoi(os.Getenv("UK_DP_CPUS"))
	if err != nil {
		t.Fatal("run via native/tests/dpdk/run.sh --suite isolation")
	}
	topology := &DPDKConfig{Workers: os.Getenv("UK_DP_WORKERS"), Ports: []string{"ring:pair0"}}
	if err := topology.LaunchDPDK(uint32(n), ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := topology.boot(uint32(n), new(string))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 130*time.Second)
	defer cancel()
	vm, err := Start(ctx, Config{
		CPUs: uint32(n), DPDK: topology, MemoryMiB: 512, ConsoleOut: os.Stderr,
		DLLPath: os.Getenv("UK_DP_DLL"), KernelPath: os.Getenv("UK_DP_KERNEL"),
		InitrdPath: os.Getenv("UK_DP_BASE"), Distro: "none",
		Mounts: []MountConfig{{HostPath: os.Getenv("UK_DP_PROBE"), GuestPath: "/probe", ReadOnly: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	all := 1<<n - 1
	apps := all &^ int(cfg.Workers)
	result := make(chan error, 1)
	go func() {
		cmd := fmt.Sprintf("set -e; grep Cpus_allowed_list /proc/1/status /proc/self/status; grep -q /uk-apps /proc/self/cgroup; cat /sys/devices/virtual/workqueue/cpumask; /probe/affinity %d %d 61", apps, all)
		r, err := vm.Exec(ctx, "sh", []string{"-c", cmd}, ExecOptions{User: "root"})
		fmt.Printf("guest: %s%s\n", r.Stdout, r.Stderr)
		if err != nil || r.ExitCode != 0 || !strings.Contains(string(r.Stdout), "PASS guest") {
			err = fmt.Errorf("guest workload exit=%d signal=%d err=%v", r.ExitCode, r.Signal, err)
		}
		result <- err
	}()
	var cycles atomic.Uint64
	go func() {
		for ctx.Err() == nil {
			b := make([]byte, 128*1024)
			for i := range b {
				b[i] = byte(i)
			}
			runtime.GC()
			runtime.KeepAlive(b)
			cycles.Add(1)
			time.Sleep(25 * time.Millisecond)
		}
	}()
	workers := map[int]int{}
	samples := 0
	start := time.Now()
	for {
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
			if samples < 100 || cycles.Load() < 100 || time.Since(start) < 60*time.Second {
				t.Fatal("insufficient load or samples")
			}
			if err := vm.Close(); err != nil {
				t.Fatal(err)
			}
			var callbacks uint64
			abi.CallbackThreads.Range(func(k, v any) bool {
				if _, ok := workers[k.(int)]; ok {
					t.Errorf("callback on worker tid=%d", k)
				}
				callbacks += v.(*atomic.Uint64).Load()
				return true
			})
			if callbacks == 0 {
				t.Fatal("no callbacks recorded")
			}
			t.Logf("samples=%d GC=%d callbacks=%d worker_callbacks=0 workers=%v elapsed=%s", samples, cycles.Load(), callbacks, workers, time.Since(start))
			return
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
		entries, err := os.ReadDir("/proc/self/task")
		if err != nil {
			t.Fatal(err)
		}
		var found int
		for _, entry := range entries {
			tid, _ := strconv.Atoi(entry.Name())
			dir := "/proc/self/task/" + entry.Name()
			comm, err := os.ReadFile(dir + "/comm")
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			var mask unix.CPUSet
			err = unix.SchedGetaffinity(tid, &mask)
			if err == unix.ESRCH {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			stat, err := os.ReadFile(dir + "/stat")
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			cpu, err := strconv.Atoi(strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))[36])
			if err != nil {
				t.Fatal(err)
			}
			var vcpu int
			if _, err := fmt.Sscanf(string(comm), "uk-vcpu%d", &vcpu); err == nil {
				if mask.Count() != 1 || !mask.IsSet(vcpu) || cpu != vcpu {
					t.Fatalf("vcpu=%d tid=%d cpu=%d affinity=%v", vcpu, tid, cpu, mask)
				}
				if apps&(1<<vcpu) == 0 {
					workers[tid] = vcpu
					found |= 1 << vcpu
				}
			} else {
				if apps&(1<<cpu) == 0 {
					t.Fatalf("management thread %s tid=%d ran on CPU %d", comm, tid, cpu)
				}
				for i := 0; i < 1024; i++ {
					if mask.IsSet(i) && apps&(1<<i) == 0 {
						t.Fatalf("management thread %s tid=%d allows CPU %d", comm, tid, i)
					}
				}
			}
		}
		if found != int(cfg.Workers) {
			t.Fatalf("worker mask=%x want=%x", found, cfg.Workers)
		}
		samples++
	}
}
