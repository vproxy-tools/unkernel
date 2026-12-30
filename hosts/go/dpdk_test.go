// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"runtime"
	"strings"
	"testing"
)

func TestDPDKConfig(t *testing.T) {
	valid := DPDKConfig{Workers: "2-3", CPUMap: "1,4,6,8", Ports: []string{"ring:pair0", "ring:pair1"}, DMA: "pool"}
	cmd := DefaultCmdline + " -- initargs"
	if runtime.GOOS != "linux" {
		if _, err := valid.boot(4, &cmd); err == nil {
			t.Fatal("non-Linux DPDK accepted")
		}
		return
	}
	got, err := valid.boot(4, &cmd)
	if err != nil || got.HostCPU[3] != 8 || got.HostCPU[1] != 4 || got.Workers != 12 || got.Ports != 2 ||
		got.PortWorkers != [2]uint64{12, 12} || got.DMA != 1 || cmd != "isolcpus=domain,2,3 "+DefaultCmdline+" -- initargs" {
		t.Fatalf("config=%+v cmd=%q err=%v", got, cmd, err)
	}
	for _, workers := range []string{"", "0", "1,1", "1-2,2", "3-2", "-1", "4", "a"} {
		bad := valid
		bad.Workers = workers
		if _, err := bad.boot(4, new(string)); err == nil {
			t.Errorf("accepted workers=%q", workers)
		}
	}
	for _, mapping := range []string{"1,2", "0,1,3,3", "0,1,2,1024"} {
		bad := valid
		bad.CPUMap = mapping
		if _, err := bad.boot(4, new(string)); err == nil {
			t.Errorf("accepted mapping=%q", mapping)
		}
	}
	for _, arg := range []string{"isolcpus=1", "nosmp", "maxcpus=1", "nr_cpus=1", "nohz_full=2"} {
		if _, err := valid.boot(4, &arg); err == nil || !strings.Contains(err.Error(), "conflicts") {
			t.Errorf("kernel option %q: %v", arg, err)
		}
	}
}

func TestDPDKDirectionalWorkers(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	for _, tc := range []struct {
		global, a, b string
	}{
		{"", "rx-workers=2,4,tx-workers=3-4", "tx-workers=4,rx-workers=2"},
		{"2-4", "workers=2,4,tx-workers=3-4", "rx-workers=2,workers=4"},
	} {
		cfg := DPDKConfig{Workers: tc.global, Ports: []string{"ring:pair0," + tc.a, "ring:pair1," + tc.b}}
		cmd := "console=hvc0"
		got, err := cfg.boot(5, &cmd)
		if err != nil || got.Workers != 28 || got.PortWorkers != [2]uint64{28, 20} ||
			got.RXWorkers != [2]uint64{20, 4} || got.TXWorkers != [2]uint64{24, 16} ||
			cmd != "isolcpus=domain,2,3,4 console=hvc0" {
			t.Errorf("%+v: got %+v %q %v", tc, got, cmd, err)
		}
	}
	for _, invalid := range []string{
		"rx-workers=1", "tx-workers=1", "rx-workers=1,tx-workers=0",
		"rx-workers=1,rx-workers=2,tx-workers=3", "workers=1,tx-workers=2,tx-workers=3",
		"rx-workers=1,tx-workers=", "rx-workers=1,tx-workers=2,2", "workers=1,tx=2",
	} {
		cfg := DPDKConfig{Ports: []string{"ring:pair0," + invalid}}
		if _, err := cfg.boot(4, new(string)); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func TestDPDKPortWorkers(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	for _, tc := range []struct {
		global, a, b string
		masks        [2]uint64
	}{
		{"", ",workers=2,4", ",workers=3", [2]uint64{20, 8}},
		{"", ",workers=2-3", ",workers=3-4", [2]uint64{12, 24}},
		{"2-4", ",workers=4,2", "", [2]uint64{20, 28}},
	} {
		cfg := DPDKConfig{Workers: tc.global, Ports: []string{"ring:pair0" + tc.a, "ring:pair1" + tc.b}}
		cmd := "console=hvc0"
		got, err := cfg.boot(5, &cmd)
		if err != nil || got.Workers != 28 || got.PortWorkers != tc.masks || cmd != "isolcpus=domain,2,3,4 console=hvc0" {
			t.Errorf("%+v: got %+v %q %v", tc, got, cmd, err)
		}
	}
	for _, tc := range []DPDKConfig{
		{Ports: []string{"ring:pair0,workers=1", "ring:pair1"}},
		{Workers: "2", Ports: []string{"ring:pair0,workers=2-3"}},
		{Workers: "2-3", Ports: []string{"ring:pair0,workers=2"}},
		{Workers: "2", Ports: []string{"ring:pair0,workers="}},
		{Ports: []string{"ring:pair0,workers=2,2"}},
		{Ports: []string{"ring:pair0,workers=2,workers=3"}},
		{Ports: []string{"ring:pair0,workers=0-2"}},
		{Ports: []string{"ring:pair0,workers=4"}},
	} {
		if _, err := tc.boot(4, new(string)); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
}
