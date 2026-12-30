/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#ifndef _WIN32

#include <stddef.h>
#include <stdint.h>
#include "unkernel.h"
#include "uk_syscall.h"

typedef uk_vm_t *    (*uk_fn_create_t)(const uk_config_t *, char *, uint64_t);
typedef void         (*uk_fn_request_stop_t)(uk_vm_t *);
typedef void         (*uk_fn_destroy_t)(uk_vm_t *);
typedef uint8_t *    (*uk_fn_arena_retain_t)(uk_vm_t *, uint64_t *, uint64_t *);
typedef void         (*uk_fn_arena_release_t)(uint8_t *);
typedef uint8_t *    (*uk_fn_arena_retain_rw_slice_t)(uk_vm_t *, uint64_t, uint64_t, void **);
typedef void         (*uk_fn_arena_release_handle_t)(void *);
typedef uint64_t     (*uk_fn_irq_word_offset_t)(uk_vm_t *);
typedef const char * (*uk_fn_linux_banner_t)(uk_vm_t *);
typedef void         (*uk_fn_resume_out_t)(uk_vm_t *, uk_exit_t *);
typedef void         (*uk_fn_raise_irq_mask_t)(uk_vm_t *, uint32_t);
typedef uint16_t     (*uk_fn_atomic_load_u16_t)(uk_vm_t *, uint64_t);
typedef void         (*uk_fn_atomic_store_u16_t)(uk_vm_t *, uint64_t, uint16_t);
typedef uint32_t     (*uk_fn_atomic_load_u32_t)(uk_vm_t *, uint64_t);
typedef void         (*uk_fn_atomic_store_u32_t)(uk_vm_t *, uint64_t, uint32_t);
typedef uint32_t     (*uk_fn_atomic_and_u32_t)(uk_vm_t *, uint64_t, uint32_t);

typedef struct uk_unix_lib {
    void                         *dl_handle;
    uk_fn_create_t                p_create;
    uk_vm_t *(*p_create_with_syscalls)(const uk_config_t *, const uk_syscall_table_t *, char *, uint64_t);
    int32_t (*p_init_all)(uk_syscall_table_t *);
    uk_fn_request_stop_t          p_request_stop;
    uk_fn_destroy_t               p_destroy;
    uk_fn_arena_retain_t          p_arena_retain;
    uk_fn_arena_release_t         p_arena_release;
    uk_fn_arena_retain_rw_slice_t p_arena_retain_rw_slice;
    uk_fn_arena_release_handle_t  p_arena_release_handle;
    uk_fn_irq_word_offset_t       p_irq_word_offset;
    uk_fn_linux_banner_t          p_linux_banner;
    uk_fn_resume_out_t            p_resume_out;
    uk_fn_raise_irq_mask_t        p_raise_irq_mask;
    uk_fn_atomic_load_u16_t       p_atomic_load_u16;
    uk_fn_atomic_store_u16_t      p_atomic_store_u16;
    uk_fn_atomic_load_u32_t       p_atomic_load_u32;
    uk_fn_atomic_store_u32_t      p_atomic_store_u32;
    uk_fn_atomic_and_u32_t        p_atomic_and_u32;
} uk_unix_lib_t;

int uk_unix_add_native_lib(const uk_unix_lib_t *lib, uintptr_t vm, const char *host, const char *target);
uint32_t  uk_unix_current_tid(void);
int       uk_unix_load(const char *path, uk_unix_lib_t *out, char *err_buf, size_t err_cap);
uintptr_t uk_unix_create(const uk_unix_lib_t *lib,
                         int network,
                         const uk_file_export_t *exports, uint32_t count,
                         uint32_t nr_cpus,
                         uint64_t memory_bytes,
                         const char *kernel_path,
                         const char *initrd_path,
                         const uint8_t *initrd_bytes,
                         uint64_t initrd_len,
                         const uint8_t *boot_spec,
                         uint64_t boot_spec_len,
                         const char *cmdline,
                         uintptr_t vm_id,
                         uint32_t flags,
                         const uk_dpdk_config_t *dpdk,
                         char *err_buf,
                         uint64_t err_cap);
void      uk_unix_request_stop(const uk_unix_lib_t *lib, uintptr_t vm);
void      uk_unix_destroy(const uk_unix_lib_t *lib, uintptr_t vm);
uintptr_t uk_unix_arena_retain(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t *out_size, uint64_t *out_rw_start);
void      uk_unix_arena_release(const uk_unix_lib_t *lib, uintptr_t base);
uintptr_t uk_unix_arena_retain_rw_slice(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t offset, uint64_t length, uintptr_t *out_handle);
void      uk_unix_arena_release_handle(const uk_unix_lib_t *lib, uintptr_t handle);
uint64_t  uk_unix_irq_word_offset(const uk_unix_lib_t *lib, uintptr_t vm);
const char *uk_unix_linux_banner(const uk_unix_lib_t *lib, uintptr_t vm);
void      uk_unix_resume_out(const uk_unix_lib_t *lib, uintptr_t vm, uk_exit_t *out);
void      uk_unix_raise_irq_mask(const uk_unix_lib_t *lib, uintptr_t vm, uint32_t mask);
uint16_t  uk_unix_atomic_load_u16(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa);
void      uk_unix_atomic_store_u16(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa, uint16_t val);
uint32_t  uk_unix_atomic_load_u32(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa);
void      uk_unix_atomic_store_u32(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa, uint32_t val);
uint32_t  uk_unix_atomic_and_u32(const uk_unix_lib_t *lib, uintptr_t vm, uint64_t gpa, uint32_t mask);

#endif /* !_WIN32 */
