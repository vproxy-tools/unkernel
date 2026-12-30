/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Layer 1 public C ABI for libunkernel (Host <-> libunkernel.dll/.so/.dylib).
 * Fixed-width integer types only (no long / size_t / ssize_t) for binary
 * stability across Windows LLP64, Unix LP64, Node N-API, Rust FFI and JVM.
 */
#pragma once

#include <stdint.h>
#include "uk_device_req.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef _WIN32
#  ifdef UK_BUILD_DLL
#    define UK_API __declspec(dllexport)
#  else
#    define UK_API __declspec(dllimport)
#  endif
#else
#  define UK_API __attribute__((visibility("default")))
#endif

#define UK_PUBLIC_ABI_VERSION 8U

typedef struct uk_vm uk_vm_t;
typedef struct uk_syscall_table uk_syscall_table_t;

typedef enum uk_exit_kind {
    UK_EXIT_IDLE  = 1, /* Guest kernel idle; timeout_ns is next timer (-1 = infinite) */
    UK_EXIT_YIELD = 2, /* Guest kernel yielded slice; host runs event loop then resumes */
    UK_EXIT_HALT  = 3, /* Clean poweroff / reboot / panic (exit_code = 0/1/2/253) */
    UK_EXIT_BUSY  = 4, /* Re-entrant uk_resume() rejected while inside a sync callback */
    UK_EXIT_ERROR = 5, /* Invalid state or fatal error */
} uk_exit_kind_t;

typedef struct uk_exit {
    uint32_t kind;        /* uk_exit_kind_t */
    int32_t  exit_code;   /* Valid when kind == UK_EXIT_HALT */
    int64_t  timeout_ns;  /* Valid when kind == UK_EXIT_IDLE */
} uk_exit_t;

typedef struct uk_host_ops {
    void *user_data;

    /* Cross-thread wakeup notification (Node -> uv_async_send, Rust -> Tokio Notify) */
    void (*notify)(void *ud);

    /* High-frequency core services: leave NULL to use libunkernel native fast-paths */
    uint64_t (*clock_monotonic)(void *ud);
    uint64_t (*clock_realtime)(void *ud);
    int32_t  (*random_get)(void *ud, uint64_t dst_gpa, uint64_t len);

    /* Console & diagnostics (invoked on Central Stack) */
    int64_t  (*console_write)(void *ud, uint64_t src_gpa, uint64_t len);
    int64_t  (*console_read)(void *ud, uint64_t dst_gpa, uint64_t len);
    uint32_t (*console_size)(void *ud); /* (rows << 16) | cols */
    void     (*panic_write)(void *ud, uint64_t src_gpa, uint64_t len);

    /* Structured synchronous device dispatch (invoked on Central Stack) */
    int32_t  (*device_call)(void *ud, uk_device_req_t *req);
} uk_host_ops_t;

#define UK_MAX_MEMORY_BYTES   (64ULL * 1024ULL * 1024ULL * 1024ULL) /* 64 GiB per-VM cap */

/* Linux SMP only. Ring ports are numbered in creation order. */
typedef struct uk_dpdk_config {
    uint64_t workers;         /* union of port masks or zero to infer it, CPU 0 reserved */
    uint16_t host_cpu[16];    /* indexed by Guest vCPU */
    uint32_t ports;
    uint32_t dma;             /* 0 auto, 1 pool, 2 full */
    uint64_t port_workers[2]; /* ascending vCPU order per port, zero inherits workers */
    uint64_t rx_workers[2];   /* zero inherits port_workers, then workers */
    uint64_t tx_workers[2];
} uk_dpdk_config_t;

typedef struct uk_config {
    uint32_t             abi_version;
    uint32_t             nr_cpus;       /* >= 1 (M0-M4: UP only; M5: SMP) */
    uint64_t             memory_bytes;  /* Contiguous guest RAM arena size (<= UK_MAX_MEMORY_BYTES) */
    const char          *kernel_path;   /* Required: external vmlinux.elf path (UTF-8) */
    const char          *initrd_path;   /* Optional: external initrd path */
    const uint8_t       *initrd_bytes;  /* Optional: in-memory initrd bytes */
    uint64_t             initrd_len;
    const char          *cmdline;       /* Optional: kernel command line */
    const uk_host_ops_t *ops;
    uint32_t             flags;         /* UK_CFG_FLAG_* */
    uint32_t             _reserved;
    const uint8_t       *boot_spec;     /* Optional NUL-terminated key=value records */
    uint64_t             boot_spec_len; /* At most 64 KiB, independent of initrd */
    const uk_dpdk_config_t *dpdk;       /* Optional, copied at creation */
} uk_config_t;

/* Config flags */
#define UK_CFG_FLAG_FORCE_HIGH_ARENA  (1U << 0) /* Require arena_base > 4 GiB (test/audit) */
#define UK_CFG_FLAG_NO_PAGE_REPORTING (1U << 1) /* Disable iOS free-page reporting */
#define UK_CFG_FLAG_C_IDLE_WAIT       (1U << 2) /* Sleep CPU 0 in C futex_wait on UK_YIELD_IDLE */
#define UK_CFG_FLAG_NATIVE_ONLY       (1U << 3) /* Native-Only mode: forbid kwemu userspace */
#define UK_CFG_FLAG_NATIVE_STAGE      (1U << 4) /* Allow native staging from guest files */
#define UK_CFG_FLAG_BPF_JIT           (1U << 5) /* Permit a per-VM code pool on desktop hosts */
#define UK_CFG_FLAG_BPF_FAR_TEST      (1U << 6) /* Test only: place the pool beyond arm64 BL range */
/* Linux guest RAM after the ELF image. Select at most one. Fixed sizes
 * require HugeTLB pages, THP only requests transparent huge pages. */
#define UK_CFG_FLAG_HUGE_2M           (1U << 7)
#define UK_CFG_FLAG_HUGE_512M         (1U << 8)
#define UK_CFG_FLAG_HUGE_1G           (1U << 9)
#define UK_CFG_FLAG_THP               (1U << 10)
#define UK_CFG_HUGEPAGE_MASK          (UK_CFG_FLAG_HUGE_2M | UK_CFG_FLAG_HUGE_512M | \
                                       UK_CFG_FLAG_HUGE_1G | UK_CFG_FLAG_THP)

UK_API uk_vm_t *uk_create(const uk_config_t *cfg, char *err_buf, uint64_t err_cap);
UK_API uk_vm_t *uk_create_with_syscalls(const uk_config_t *cfg, const uk_syscall_table_t *table,
                                        char *err_buf, uint64_t err_cap);
#ifdef __linux__
/* Register an additional Hybrid native library directory before first resume.
 * Pass an empty host_dir to exclude target from automatic host lookups.
 * Paths must be absolute. Returns zero or a negative errno. */
UK_API int uk_add_native_lib(uk_vm_t *vm, const char *host_dir, const char *target);
#endif
UK_API void     uk_request_stop(uk_vm_t *vm);
UK_API void     uk_destroy(uk_vm_t *vm);

/* Refcounted Arena access for internal runtime / N-API External ArrayBuffer finalizers */
UK_API uint8_t *uk_arena_retain(uk_vm_t *vm, uint64_t *out_size, uint64_t *out_rw_start);
UK_API void     uk_arena_release(uint8_t *arena_base);

/* Range-checked RW views. Keep the guest allocation live until release:
 * a host handle prevents remapping but cannot prevent Linux reallocation. */
UK_API uint8_t *uk_arena_retain_rw_slice(uk_vm_t *vm, uint64_t offset, uint64_t len, void **out_handle);
UK_API void     uk_arena_release_handle(void *arena_handle);

UK_API uint64_t    uk_irq_word_offset(uk_vm_t *vm);
UK_API const char *uk_linux_banner(uk_vm_t *vm);

/* Drive CPU 0 until idle / yield / halt / busy / error (must run on Central Stack) */
UK_API uk_exit_t uk_resume(uk_vm_t *vm);
/* Out-parameter variant for FFI callers without 16-byte struct-return ABI (e.g. zero-cgo Go) */
UK_API void      uk_resume_out(uk_vm_t *vm, uk_exit_t *out);

/* Thread-safe host IRQ bitmask injection (atomic OR + notify if needed) */
UK_API void uk_raise_irq_mask(uk_vm_t *vm, uint32_t irq_mask);

/* Range-checked atomic guest-memory helpers for shared rings/queues in Native SMP */
UK_API uint16_t uk_atomic_load_u16(uk_vm_t *vm, uint64_t gpa);
UK_API void     uk_atomic_store_u16(uk_vm_t *vm, uint64_t gpa, uint16_t val);
UK_API uint32_t uk_atomic_load_u32(uk_vm_t *vm, uint64_t gpa);
UK_API void     uk_atomic_store_u32(uk_vm_t *vm, uint64_t gpa, uint32_t val);
UK_API uint32_t uk_atomic_and_u32(uk_vm_t *vm, uint64_t gpa, uint32_t mask);

#ifdef __cplusplus
}
#endif
