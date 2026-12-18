// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	uk "unkernel-host"
)

func main() {}

func init() { fmt.Println("INITIALIZED Go") }

func config(dir, disk string, mib, cpus uint32) uk.Config {
	return uk.Config{
		KernelPath: filepath.Join(dir, "Frameworks", "Kernel.framework", "Kernel"),
		InitrdPath: filepath.Join(dir, "base.cpio"),
		Distro:     filepath.Join(dir, "alpine.erofs"),
		DataDisk:   disk, DataTemplate: filepath.Join(dir, "kwdata.kwsparse.gz"),
		CPUs: cpus, MemoryMiB: uint64(mib), ConsoleOut: os.Stdout,
		NAT: &uk.NATConfig{AllowHostLoopback: false},
	}
}

// No Go pointer crosses the C boundary. A reader takes a Go reference
// before blocking so closing the session can wake it without a registry lock.
type session struct {
	owner C.uint64_t
	pty   *uk.PTYSession
}

type machine struct {
	vm     *uk.VM
	life   context.Context
	cancel context.CancelFunc
}

var (
	mu       sync.Mutex
	next     C.uint64_t
	machines = map[C.uint64_t]*machine{}
	sessions = map[C.uint64_t]session{}
)

func lookup(id C.uint64_t) *uk.PTYSession {
	mu.Lock()
	defer mu.Unlock()
	return sessions[id].pty
}

//export UKStart
func UKStart(dir, disk *C.char, mib, cpus C.uint32_t) C.uint64_t {
	vm, err := uk.Start(context.Background(), config(C.GoString(dir), C.GoString(disk), uint32(mib), uint32(cpus)))
	if err != nil {
		fmt.Println("start:", err)
		return 0
	}
	mu.Lock()
	defer mu.Unlock()
	next++
	life, cancel := context.WithCancel(context.Background())
	machines[next] = &machine{vm, life, cancel}
	return next
}

// UKWait observes CPU 0 independently of the PTY. UKStop remains the sole
// owner of cleanup, whether shutdown originated in the guest or the UI.
//
//export UKWait
func UKWait(id C.uint64_t) {
	mu.Lock()
	m := machines[id]
	mu.Unlock()
	if m != nil {
		m.vm.Wait(context.Background())
		m.cancel() // Interrupt any attempt to reconnect during guest shutdown.
	}
}

func shutdown(vm *uk.VM) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	result, err := vm.Shutdown(ctx)
	if err := finish(vm, result, err); err != nil {
		return err
	}
	if result.Reason != uk.ExitPoweroff || result.Code != 0 {
		return fmt.Errorf("unexpected halt: %+v", result)
	}
	return nil
}

func finish(vm *uk.VM, result uk.ExitResult, err error) error {
	closeErr := vm.Close()
	fmt.Printf("SHUTDOWN %s halt=%d err=%v\n", result.Reason, result.Code, err)
	if err != nil {
		return err
	}
	return closeErr
}

//export UKStop
func UKStop(id C.uint64_t) C.int {
	mu.Lock()
	m := machines[id]
	delete(machines, id)
	var pending []*uk.PTYSession
	for k, s := range sessions {
		if s.owner == id {
			delete(sessions, k)
			pending = append(pending, s.pty)
		}
	}
	mu.Unlock()
	if m == nil {
		return -1
	}
	defer m.cancel()
	for _, s := range pending {
		s.Close()
	}
	if m.life.Err() != nil {
		result, waitErr := m.vm.Wait(context.Background())
		// Publish a reboot only after the old VM has released the disk and
		// kernel mapping. A panic or failed teardown must not restart it.
		if finish(m.vm, result, waitErr) != nil {
			return -1
		}
		switch result.Reason {
		case uk.ExitPoweroff:
			return 0
		case uk.ExitReboot:
			return 2
		default:
			return -1
		}
	}
	if shutdown(m.vm) != nil {
		return -1
	}
	return 0
}

//export UKOpen
func UKOpen(id C.uint64_t, rows, cols C.uint16_t) C.uint64_t {
	mu.Lock()
	m := machines[id]
	mu.Unlock()
	if m == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(m.life, 30*time.Second)
	defer cancel()
	s, err := m.vm.OpenPTY(ctx, uk.PTYOptions{Term: "xterm-256color", Rows: uint16(rows), Cols: uint16(cols)})
	if err != nil {
		if m.life.Err() != nil {
			return ^C.uint64_t(0)
		}
		fmt.Println("open PTY:", err)
		return 0
	}
	mu.Lock()
	if machines[id] != m || m.life.Err() != nil {
		mu.Unlock()
		s.Close()
		return ^C.uint64_t(0)
	}
	defer mu.Unlock()
	next++
	sessions[next] = session{id, s}
	return next
}

//export UKRead
func UKRead(id C.uint64_t, buf unsafe.Pointer, size C.int) C.int {
	s := lookup(id)
	if s == nil || buf == nil || size < 1 || size > 65536 {
		return -1
	}
	n, err := s.Read(unsafe.Slice((*byte)(buf), int(size)))
	if n == 0 && err != nil && err != io.EOF {
		return -1
	}
	return C.int(n)
}

//export UKWrite
func UKWrite(id C.uint64_t, buf unsafe.Pointer, size C.int) C.int {
	s := lookup(id)
	if s == nil || buf == nil || size < 1 || size > 65536 {
		return -1
	}
	n, err := s.Write(C.GoBytes(buf, size))
	if err != nil {
		return -1
	}
	return C.int(n)
}

//export UKResize
func UKResize(id C.uint64_t, rows, cols C.uint16_t) C.int {
	s := lookup(id)
	if s == nil || s.Resize(uint16(rows), uint16(cols)) != nil {
		return -1
	}
	return 0
}

//export UKClosePTY
func UKClosePTY(id C.uint64_t) {
	mu.Lock()
	s := sessions[id].pty
	delete(sessions, id)
	mu.Unlock()
	if s != nil {
		s.Close()
	}
}

//export UKCheck
func UKCheck(dir, disk, mode *C.char) C.int {
	if err := check(config(C.GoString(dir), C.GoString(disk), 512, 2), C.GoString(mode)); err != nil {
		fmt.Println("CHECK FAILED", err)
		return 1
	}
	return 0
}
