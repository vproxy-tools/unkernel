// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package testmetrics

/*
#include <libproc.h>
#include <unistd.h>
#include <stdlib.h>
#include <mach/mach.h>

// Reading /dev/fd races with concurrent closes in the Go runtime.
static int count_fds(void) {
    for (int count = 128; ; count *= 2) {
        int size = count * sizeof(struct proc_fdinfo);
        void *buf = malloc(size);
        if (!buf) return -1;
        int used = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, buf, size);
        free(buf);
        if (used <= 0) return -1;
        if (used < size) return used / sizeof(struct proc_fdinfo);
    }
}

static int sample(struct proc_taskinfo *task, uint64_t *footprint) {
    task_vm_info_data_t vm;
    mach_msg_type_number_t n = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &n) != KERN_SUCCESS)
        return 0;
    *footprint = vm.phys_footprint;
    return proc_pidinfo(getpid(), PROC_PIDTASKINFO, 0, task, sizeof(*task)) == sizeof(*task);
}
*/
import "C"

import (
	"testing"
)

func Sample(t *testing.T) Metrics {
	t.Helper()
	fds := C.count_fds()
	var task C.struct_proc_taskinfo
	var footprint C.uint64_t
	if fds < 0 || C.sample(&task, &footprint) == 0 {
		t.Fatal("cannot read Darwin task info")
	}
	return Metrics{
		Handles: uint32(fds), Threads: int(task.pti_threadnum),
		PrivateMiB: float64(footprint) / (1 << 20), WorkingMiB: float64(task.pti_resident_size) / (1 << 20),
	}
}
