// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
)

// Re-exec before opening the VM. The parent owns no guest resources and
// returns a PID only after the detached child has successfully started it.
func background(ctx context.Context, args []string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	cmd := exec.Command(exe, append([]string{"_run"}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.ExtraFiles = []*os.File{w}
	err = cmd.Start()
	w.Close()
	if err != nil {
		return 0, err
	}
	stop := context.AfterFunc(ctx, func() { cmd.Process.Signal(syscall.SIGTERM) })
	status, err := io.ReadAll(r)
	stop()
	if err != nil || string(status) != "OK" {
		e := cmd.Wait()
		if err != nil {
			return 0, err
		}
		if len(status) == 0 {
			return 0, fmt.Errorf("detached startup failed: %v", e)
		}
		return 0, fmt.Errorf("%s", status)
	}
	fmt.Println(cmd.Process.Pid)
	return 0, cmd.Process.Release()
}
