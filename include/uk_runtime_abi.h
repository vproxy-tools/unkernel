/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Layer 2 internal binary contract between libunkernel (DLL/.so/.dylib)
 * and the external LP64 PIE kernel image (vmlinux.elf).
 *
 * vmlinux.elf has ZERO undefined external symbols (--no-undefined). All
 * runtime calls cross into libunkernel through uk_boot_info.yield_entry.
 */
#pragma once

#include "uk_device_req.h"
#include "uk_syscall_types.h"

#define UK_RUNTIME_ABI_VERSION 13U
#define UK_ELF_NOTE_NAME       "UNKERNEL"
#define UK_ELF_NOTE_TYPE_INFO  0x4B570001U

#define UK_ARCH_X86_64         1U
#define UK_ARCH_AARCH64        2U

#define UK_IMG_FLAG_SMP        (1U << 0)
#define UK_IMG_FLAG_DEBUG      (1U << 1)

#define UK_IMG_FLAG_REL_STACK  (1U << 2)
#define UK_IMG_FLAG_PAGE_REPORTING (1U << 3)
#define UK_IMG_FLAG_HOST_SOCKET    (1U << 6)
#define UK_IMG_FLAG_HOST_FILE      (1U << 7)
/* Bits 8..11 used incompatible per-thread pools. */
#define UK_IMG_FLAG_NATIVE         (1U << 12)
#define UK_IMG_FLAG_USER_ABI_X64   (1U << 13)
#define UK_IMG_FLAG_NO_EMU         (1U << 14)
#define UK_IMG_FLAG_NATIVE_LIB     (1U << 16) /* accepts UKN_OPEN_LIBRARY */
#define UK_IMG_FLAG_KWBOX          (1U << 15) /* can start the embedded AArch64 launcher */
#define UK_IMG_FLAG_DPDK           (1U << 17) /* SMP worker isolation and DPDK boot fields */

#define UK_BOOT_FLAG_PAGE_REPORTING (1U << 0)
#define UK_BOOT_FLAG_HOST_SOCKET    (1U << 1)
#define UK_BOOT_FLAG_HOST_FILE      (1U << 2)
#define UK_BOOT_FLAG_WIDE_INO       (1U << 3)
#define UK_BOOT_FLAG_NATIVE         (1U << 4)
#define UK_BOOT_FLAG_NATIVE_ONLY    (1U << 5)
#define UK_BOOT_FLAG_NATIVE_ROOTFS  (1U << 6) /* Host installed an isolated interpreter root */
#define UK_BOOT_FLAG_KWBOX          (1U << 7) /* initrd slot carries a static AArch64 ELF */
#define UK_BOOT_FLAG_BPF_JIT        (1U << 8) /* host offers UK_YIELD_BPF_CODE */

#define UK_BPF_POOL_BYTES (16U << 20)
enum uk_bpf_code_op {
    UK_BPF_CODE_ALLOC = 1, /* (0, bytes) -> RW kernel VA or negative Linux errno */
    UK_BPF_CODE_PUBLISH,   /* (VA, original bytes) -> RX, flush instruction cache */
    UK_BPF_CODE_FREE,      /* (VA, original bytes) -> inaccessible */
};

struct uk_host_socket_req {
    uint32_t size, op, reserved;
    uint64_t token, data_gpa, len;
    struct uk_socket_args args;
    struct uk_socket_result result;
};
UK_STATIC_ASSERT(sizeof(struct uk_host_socket_req) == 152, "socket request ABI");
UK_STATIC_ASSERT(offsetof(struct uk_host_socket_req, result) == 88, "socket output offset");

enum uk_host_file_action {
    UK_FILE_SUBMIT = 1, UK_FILE_RING, UK_FILE_CANCEL, UK_FILE_IPC
};

/* Private Linux file-provider operations. request_id is the endpoint token,
 * target[0] is a resolved export path for addressed calls. Only bytes cross
 * the VM boundary, never descriptors or credentials. */
enum uk_ipc_op {
    UK_IPC_SOCKET = 0x100, UK_IPC_FIFO, UK_IPC_MKFIFO, UK_IPC_CLOSE,
    UK_IPC_BIND, UK_IPC_CONNECT, UK_IPC_DISCONNECT, UK_IPC_LISTEN, UK_IPC_ACCEPT,
    UK_IPC_SEND, UK_IPC_RECV, UK_IPC_SHUTDOWN, UK_IPC_POLL, UK_IPC_DRAIN,
    UK_IPC_SETOPT, UK_IPC_GETOPT, UK_IPC_INQ, UK_IPC_OUTQ, UK_IPC_PEER, UK_IPC_WRITER
};
#define UK_IPC_MAX_IO (256U * 1024U)
struct uk_ipc_address {
    uint32_t flags;
    char path[108];
};

struct uk_host_file_target {
    uint32_t target_kind;
    uint64_t token, dir_token, path_gpa, path_len;
};

struct uk_host_file_req {
    uint32_t size, action, op;
    uint64_t request_id;
    struct uk_host_file_target target[2];
    uint64_t offset, data_gpa, len;
    uint32_t flags, mode, uid, gid;
    uint64_t limit, input_len;
};
UK_STATIC_ASSERT(sizeof(struct uk_host_file_req) == 160, "file request ABI");

#define UK_REPORT_MAX 32U

struct uk_free_range {
    uint64_t gpa;
    uint64_t bytes;
};

/* Embedded in vmlinux.elf .note.unkernel (PT_NOTE) for load-time validation */
struct uk_image_info {
    uint32_t runtime_abi_version;
    uint32_t device_abi_version;
    uint32_t arch;            /* UK_ARCH_* */
    uint32_t flags;           /* UK_IMG_FLAG_* */
    uint32_t thread_size;     /* e.g. 65536 */
    uint32_t _reserved;
};

UK_STATIC_ASSERT(sizeof(struct uk_image_info) == 24, "uk_image_info must be 24 bytes");

enum uk_yield_kind {
    UK_YIELD_REGISTER   = 1,  /* Early kernel registration of host_irqs / banner / prof */
    UK_YIELD_CLOCK_MONO = 2,
    UK_YIELD_CLOCK_REAL = 3,
    UK_YIELD_RANDOM     = 4,
    UK_YIELD_CON_WRITE  = 5,
    UK_YIELD_CON_READ   = 6,
    UK_YIELD_CON_SIZE   = 7,
    UK_YIELD_PANIC_MSG  = 8,
    UK_YIELD_DEVICE     = 9,  /* Uses uk_yield_req.device (uk_device_req_t) */
    UK_YIELD_IDLE       = 10,
    UK_YIELD_SLICE      = 11,
    UK_YIELD_HALT       = 12,
    UK_YIELD_CPU_START  = 13, /* M5 SMP */
    UK_YIELD_FUTEX_WAIT = 14, /* M5 SMP */
    UK_YIELD_FUTEX_WAKE = 15, /* M5 SMP */
    UK_YIELD_REPORT_FREE = 16, /* a0: uk_free_range[] GPA, a1: count, synchronous */
    UK_YIELD_HOST_SOCKET = 17, /* a0: request GPA, a1: size, a2: zero */
    UK_YIELD_HOST_FILE   = 18,
    /* Yield 19 (NATIVE_READY) and 23 (NATIVE_KILL) were removed in v7. */
    UK_YIELD_NATIVE_RECV  = 20, /* a0: ukn_request GPA, -EAGAIN if empty */
    UK_YIELD_NATIVE_SEND  = 21, /* a0: ukn_response GPA */
    UK_YIELD_NATIVE_EXEC  = 22, /* a0: ukn_exec GPA, a1: size */
    UK_YIELD_NATIVE_SIGNAL = 24, /* a0: stable task/process id, a1: signal, a2: flags */
    UK_YIELD_NATIVE_CONFIG = 25, /* a0: version, a1: window size, a2: vCPUs -> task limit */
    UK_YIELD_NATIVE_TRANSFER = 26, /* a0: ukn_transfer GPA, synchronous */
    UK_YIELD_NATIVE_REPLY = 27, /* a0: ukn_reply_arg GPA (resp + optional inline push) */
    UK_YIELD_NATIVE_TAKE_FRAME = 28, /* a0: req_id, a1: frame GPA (0=discard/zero-copy), a2: meta_len/flags */
    UK_YIELD_NATIVE_REG_POOL = 29, /* a0: u64 slot GPAs array GPA, a1: count, a2: 0 */
    UK_YIELD_NATIVE_REG_RING = 30, /* a0: ring GPA, a1: ring bytes, a2: 0 */
    UK_YIELD_NATIVE_RING_WAKE = 31, /* a0: ring slot index, a1: 0, a2: 0 */
    UK_YIELD_NATIVE_PID_MAX = 32, /* returns host /proc/sys/kernel/pid_max */
    UK_YIELD_NATIVE_STAGE_MMAP = 33, /* a0: uk_native_mmap_arg GPA -> 0 or -errno */
    UK_YIELD_BPF_CODE = 34, /* a0: uk_bpf_code_op, a1: VA, a2: bytes */
    UK_YIELD_DPDK = 35, /* a0: uk_dpdk_op, a1: port, a2: batch GPA or generation */
};

enum uk_dpdk_op {
    UK_DPDK_UP = 1, UK_DPDK_DOWN, UK_DPDK_POLL, UK_DPDK_POOL,
    UK_DPDK_CHANNELS, UK_DPDK_RESET, UK_DPDK_TX
};

#define UK_DPDK_BURST 32U
#define UK_DPDK_FRAME 1536U
#define UK_DPDK_PAGES 256U
#define UK_DPDK_PAGE 4096U
#define UK_DPDK_HEAD 256U

struct uk_dpdk_packet {
    uint64_t gpa;
    uint32_t len;
    uint32_t flags;
};

#define UK_DPDK_POOL_ONLY 1 /* UK_DPDK_UP result for a restricted domain */
#define UK_DPDK_TX_DEPTH 512U
#define UK_DPDK_TX_SEGS 8U

enum uk_dpdk_tx_reason {
    UK_DPDK_TX_SHARED, UK_DPDK_TX_BASELINE, UK_DPDK_TX_UNMAPPED,
    UK_DPDK_TX_LIMIT, UK_DPDK_TX_FRAG_LIST, UK_DPDK_TX_REASONS
};

struct uk_dpdk_tx {
    uint64_t token;
    uint32_t count, reason;
    struct uk_dpdk_packet seg[UK_DPDK_TX_SEGS];
};

struct uk_dpdk_batch {
    uint32_t generation, queue;
    uint32_t rx_budget, tx_count;
    uint32_t received, sent;
    uint64_t pool_gpa;
    uint32_t recycle_count, reserved;
    uint32_t recycle[UK_DPDK_BURST]; /* generation + 8-bit page index */
    struct uk_dpdk_packet rx[UK_DPDK_BURST];
    struct uk_dpdk_tx tx[UK_DPDK_BURST];
    uint32_t completion_count, reserved_tx;
    uint64_t completed[UK_DPDK_BURST];
};

UK_STATIC_ASSERT(sizeof(struct uk_dpdk_batch) == 5552, "DPDK burst ABI");

struct uk_native_mmap_arg {
    uint64_t task, id, token;
    uint32_t slot, generation, flags, reserved;
};
UK_STATIC_ASSERT(sizeof(struct uk_native_mmap_arg) == 40, "native mmap arg ABI");

struct uk_kernel_reg {
    uint64_t host_irqs_gpa;       /* __pa(&wasm_host_irqs) */
    uint64_t linux_banner_gpa;    /* __pa(linux_banner) */
    uint64_t prof_gpa;            /* __pa(&kw_prof) */
    uint64_t secondary_entry_va;  /* M5 SMP: kw_secondary_entry */
};

UK_STATIC_ASSERT(sizeof(struct uk_kernel_reg) == 32, "uk_kernel_reg must be 32 bytes");

/* Argument block passed by GPA in UK_YIELD_CPU_START (req->basic.a0) */
struct uk_cpu_start_arg {
    uint32_t cpu;                 /* 1 .. nr_cpus - 1 */
    uint32_t _pad;
    uint64_t idle_va;             /* struct task_struct *idle (passed as arg0 to secondary_entry_va) */
    uint64_t stack_top_va;        /* 16-byte aligned kernel stack top inside idle's stack */
    uint64_t vcpu_slot_gpa;       /* GPA of u64 slot where libunkernel writes secondary host_vcpu */
    uint64_t irq_word_gpa;        /* GPA of kw_irq_words[cpu] for host stop/wakeup */
};

UK_STATIC_ASSERT(sizeof(struct uk_cpu_start_arg) == 40, "uk_cpu_start_arg must be 40 bytes");

struct uk_yield_req {
    uint32_t kind;                /* enum uk_yield_kind */
    uint32_t flags;               /* Reserved */
    union {
        struct {
            uint64_t a0;
            uint64_t a1;
            uint64_t a2;
            int64_t  ret;
        } basic;
        uk_device_req_t device;   /* Direct embed: identical layout to Layer 1 */
    };
};

UK_STATIC_ASSERT(sizeof(struct uk_yield_req) == 96, "uk_yield_req must be 96 bytes");
UK_STATIC_ASSERT(offsetof(struct uk_yield_req, basic) == 8, "uk_yield_req.basic offset");
UK_STATIC_ASSERT(offsetof(struct uk_yield_req, device) == 8, "uk_yield_req.device offset");

/* SysV ABI callable yield function pointer injected via uk_boot_info.yield_entry */
typedef int64_t (*uk_yield_fn_t)(uint64_t host_vcpu, struct uk_yield_req *req);

/* Passed to _start(const struct uk_boot_info *boot) in Arena memory */
struct uk_boot_info {
    uint32_t runtime_abi_version;
    uint32_t struct_size;
    uint32_t nr_cpus;
    uint32_t flags;              /* UK_BOOT_FLAG_* */
    uint64_t arena_base;          /* uk_phys_base, thread-aligned unless REL_STACK */
    uint64_t ram_size;
    uint64_t initrd_gpa;          /* 0 if no initrd */
    uint64_t initrd_size;
    uint64_t cmdline_gpa;         /* NUL-terminated command line GPA (0 if none) */
    uint64_t host_vcpu;           /* Opaque CPU 0 handle returned verbatim to yield_entry */
    uint64_t host_page_size;     /* bytes, required when reporting */
    uint64_t yield_entry;         /* uk_yield_fn_t (SysV x64 / AAPCS64 callable) */
    uint64_t boot_spec_gpa;       /* NUL-delimited key=val boot spec GPA (0 if none) */
    uint64_t boot_spec_size;
    uint32_t dpdk_workers;       /* Union of isolated guest vCPUs */
    uint16_t dpdk_tx_workers[2];
    uint32_t dpdk_ports;         /* zero when disabled */
    uint16_t dpdk_rx_workers[2]; /* Nonempty for each port, ascending queue order */
};

UK_STATIC_ASSERT(offsetof(struct uk_boot_info, dpdk_workers) == 96, "DPDK boot offset");
UK_STATIC_ASSERT(offsetof(struct uk_boot_info, dpdk_tx_workers) == 100, "DPDK TX masks");
UK_STATIC_ASSERT(offsetof(struct uk_boot_info, dpdk_rx_workers) == 108, "DPDK port masks");
UK_STATIC_ASSERT(sizeof(struct uk_boot_info) == 112, "uk_boot_info must be 112 bytes");
