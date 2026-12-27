// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package unkernel

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"syscall"

	"unkernel-host/internal/abi"
	"unkernel-host/internal/runtime"
)

// BootError identifies a failure before the initial process was launched.
// Code is the launcher's exit status. Errno is a Linux guest errno.
type BootError struct {
	Code        int
	Stage, Path string
	Errno       int
}

func (e *BootError) Error() string {
	return fmt.Sprintf("unkernel: boot %s %q: %v (guest errno %d)", e.Stage, e.Path, syscall.Errno(e.Errno), e.Errno)
}

// Device calls are serialized on CPU 0. Only the first terminal state wins,
// even when init exits between reporting ready and Start beginning to wait.
type bootStatus struct {
	configured, finished bool
	result               chan error
}

func (b *bootStatus) report(vm *runtime.VM, req *abi.DeviceReq) int32 {
	req.Result = abi.ErrnoEINVAL
	if req.Argc != 2 || req.Flags != 0 || b.finished {
		return int32(req.Result)
	}
	var err error
	switch req.OpID {
	case 1: // configured
		if b.configured {
			return int32(req.Result)
		}
		b.configured = true
		req.Result = 0
		return 0
	case 2: // ready
		if !b.configured {
			return int32(req.Result)
		}
	case 3: // failed: exit code, errno, stage, optional path
		p, ok := vm.SliceRO(req.Args[0], req.Args[1])
		if !ok || len(p) > 4096+128 {
			return int32(req.Result)
		}
		fields := strings.SplitN(string(p), " ", 4)
		if len(fields) != 4 {
			return int32(req.Result)
		}
		code, e1 := strconv.Atoi(fields[0])
		num, e2 := strconv.Atoi(fields[1])
		if e1 != nil || e2 != nil || code < 125 || code > 127 || num < 1 || num > 4095 || fields[2] == "" {
			return int32(req.Result)
		}
		err = &BootError{Code: code, Errno: num, Stage: fields[2], Path: fields[3]}
	default:
		return int32(req.Result)
	}
	b.finished = true
	b.result <- err
	req.Result = 0
	return 0
}

func (b *bootStatus) wait(ctx context.Context, rt *runtime.VM) error {
	select {
	case err := <-b.result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-rt.Done():
		select {
		case err := <-b.result:
			return err
		default:
			res, _ := rt.Wait(nil)
			return fmt.Errorf("unkernel: guest exited before boot completed (%s, code %d)", res.Reason, res.Code)
		}
	}
}
