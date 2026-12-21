// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#include <linux/syscalls.h>
#include <asm/syscall.h>
#include <linux/dirent.h>
#include <linux/fs.h>
#include <linux/kexec.h>
#include <linux/socket.h>
#include <linux/statfs.h>
#include <uapi/linux/bpf.h>
#include <uapi/linux/eventpoll.h>
#include <uapi/linux/futex.h>
#include <uapi/linux/io_uring.h>
#include <uapi/linux/landlock.h>
#include <uapi/linux/lsm.h>
#include <uapi/linux/mman.h>
#include <uapi/linux/mount.h>
#include <uapi/linux/mqueue.h>
#include <uapi/linux/msg.h>
#include <uapi/linux/nsfs.h>
#include <uapi/linux/openat2.h>
#include <uapi/linux/perf_event.h>
#include <uapi/linux/poll.h>
#include <uapi/linux/rseq.h>
#include <uapi/linux/sched/types.h>
#include <uapi/linux/shm.h>
#include <uapi/linux/times.h>
#include <uapi/linux/utime.h>
#include <uapi/linux/utsname.h>
#include <uapi/linux/xattr.h>
#include "private_types.h"

/* Three 32-bit words per type: argument size, integer kind, base type size. */
#define MEASURE(T, base_size) sizeof(T), _Generic((T){0},               \
        signed char: 'i', short: 'i', int: 'i', long: 'i',             \
        long long: 'i', unsigned char: 'u', unsigned short: 'u',       \
        unsigned int: 'u', unsigned long: 'u', unsigned long long: 'u', \
        default: 'p'), base_size,

static const unsigned int sizes[] __used __section(".syscall_sizes") = {
        MEASURE(typeof(sys_call_table[0](NULL)), 0)
#include "types.h"
};
