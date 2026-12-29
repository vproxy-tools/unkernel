/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _WIN32
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal self-contained ELF64 definitions (no Linux headers required on Windows) */
#define EI_NIDENT        16
#define ELFMAG0          0x7f
#define ELFMAG1          'E'
#define ELFMAG2          'L'
#define ELFMAG3          'F'
#define ELFCLASS64       2
#define ELFDATA2LSB      1
#define ET_DYN           3

#define PT_LOAD          1
#define PT_DYNAMIC       2
#define PT_NOTE          4

#define PF_X             1U
#define PF_W             2U
#define PF_R             4U

#define DT_NULL          0
#define DT_PLTRELSZ      2
#define DT_STRTAB        5
#define DT_SYMTAB        6
#define DT_RELA          7
#define DT_RELASZ        8
#define DT_RELAENT       9
#define DT_JMPREL        23

#define UK_R_NONE          0
#if defined(__aarch64__)
#define UK_ELF_MACHINE     183
#define UK_IMAGE_ARCH      UK_ARCH_AARCH64
#define UK_ARCH_NAME       "aarch64"
#define UK_R_GLOB_DAT      1025
#define UK_R_RELATIVE      1027
#else
#define UK_ELF_MACHINE     62
#define UK_IMAGE_ARCH      UK_ARCH_X86_64
#define UK_ARCH_NAME       "x86_64"
#define UK_R_GLOB_DAT      6
#define UK_R_RELATIVE      8
#endif

#define SHN_UNDEF        0
#define STB_WEAK         2
#define ELF64_R_SYM(i)   ((uint32_t)((i) >> 32))
#define ELF64_R_TYPE(i)  ((uint32_t)((i) & 0xffffffffULL))
#define ELF64_ST_BIND(i) ((i) >> 4)

typedef struct {
    uint8_t  e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

typedef struct {
    int64_t  d_tag;
    uint64_t d_val;
} Elf64_Dyn;

typedef struct {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
} Elf64_Rela;

typedef struct {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} Elf64_Sym;

typedef struct {
    uint32_t n_namesz;
    uint32_t n_descsz;
    uint32_t n_type;
} Elf64_Nhdr;

static uint64_t align_up(uint64_t v, uint64_t a)
{
    return (v + a - 1ULL) & ~(a - 1ULL);
}

static uint8_t *read_entire_file_utf8(const char *path, uint64_t *out_size,
                                      char *err, uint64_t err_cap)
{
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    if (wlen <= 0) {
        uk_set_err(err, err_cap, "invalid UTF-8 path");
        return NULL;
    }
    wchar_t *wpath = (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t));
    if (!wpath) {
        uk_set_err(err, err_cap, "out of memory");
        return NULL;
    }
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wlen);

    HANDLE h = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        uk_set_err(err, err_cap, "cannot open file '%s' (err=%lu)",
                   path, (unsigned long)GetLastError());
        return NULL;
    }

    LARGE_INTEGER fsz;
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0) {
        CloseHandle(h);
        uk_set_err(err, err_cap, "empty or unreadable file '%s'", path);
        return NULL;
    }

    uint64_t total = (uint64_t)fsz.QuadPart;
    uint8_t *buf = (uint8_t *)malloc((size_t)total);
    if (!buf) {
        CloseHandle(h);
        uk_set_err(err, err_cap, "out of memory reading '%s' (%llu bytes)",
                   path, (unsigned long long)total);
        return NULL;
    }

    uint64_t got = 0;
    while (got < total) {
        DWORD chunk = (total - got > 0x40000000ULL) ? 0x40000000U : (DWORD)(total - got);
        DWORD n = 0;
        if (!ReadFile(h, buf + got, chunk, &n, NULL) || n == 0) {
            DWORD le = GetLastError();
            free(buf);
            CloseHandle(h);
            uk_set_err(err, err_cap, "ReadFile '%s' failed (err=%lu)", path, (unsigned long)le);
            return NULL;
        }
        got += n;
    }
    CloseHandle(h);
    *out_size = total;
    return buf;
#else
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        uk_set_err(err, err_cap, "cannot open file '%s': %s", path, strerror(errno));
        return NULL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        uk_set_err(err, err_cap, "empty or unreadable file '%s'", path);
        return NULL;
    }

    uint64_t total = (uint64_t)st.st_size;
    /* Release large scratch images immediately even when a different
     * host thread starts each VM. libc may retain one heap per thread. */
    uint8_t *buf = mmap(NULL, (size_t)total, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        close(fd);
        uk_set_err(err, err_cap, "out of memory reading '%s' (%llu bytes)",
                   path, (unsigned long long)total);
        return NULL;
    }

    uint64_t got = 0;
    while (got < total) {
        size_t chunk = (total - got > 0x40000000ULL) ? 0x40000000U : (size_t)(total - got);
        ssize_t n = read(fd, buf + got, chunk);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            munmap(buf, (size_t)total);
            close(fd);
            uk_set_err(err, err_cap, "read '%s' failed: %s", path, strerror(e));
            return NULL;
        }
        if (n == 0) {
            munmap(buf, (size_t)total);
            close(fd);
            uk_set_err(err, err_cap, "unexpected EOF reading '%s'", path);
            return NULL;
        }
        got += (uint64_t)n;
    }
    close(fd);
    *out_size = total;
    return buf;
#endif
}

#ifndef UK_IOS
/* Relocations may update read-only data before mprotect, but never code,
 * the low guard, or memory outside the loaded image. */
static int in_data_segment(const Elf64_Phdr *phdrs, uint16_t count, uint64_t addr, uint64_t len)
{
    for (uint16_t i = 0; i < count; ++i) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type == PT_LOAD && !(ph->p_flags & PF_X) && addr >= ph->p_vaddr &&
            len <= ph->p_memsz && addr - ph->p_vaddr <= ph->p_memsz - len)
            return 1;
    }
    return 0;
}

static int parse_unkernel_note(const uint8_t *file_buf, uint64_t file_size,
                               const Elf64_Phdr *ph, struct uk_image_info *out_info)
{
    if (ph->p_offset > file_size || ph->p_filesz > file_size - ph->p_offset)
        return 0;

    uint64_t off = ph->p_offset;
    uint64_t end = ph->p_offset + ph->p_filesz;
    while (off + sizeof(Elf64_Nhdr) <= end) {
        Elf64_Nhdr nh;
        memcpy(&nh, file_buf + off, sizeof(nh));
        off += sizeof(nh);

        uint64_t name_aligned = align_up(nh.n_namesz, 4);
        uint64_t desc_aligned = align_up(nh.n_descsz, 4);
        if (name_aligned > end - off)
            break;
        const char *name = (const char *)(file_buf + off);
        off += name_aligned;
        if (desc_aligned > end - off)
            break;
        const uint8_t *desc = file_buf + off;
        off += desc_aligned;

        if (nh.n_type == UK_ELF_NOTE_TYPE_INFO &&
            nh.n_namesz == sizeof(UK_ELF_NOTE_NAME) &&
            memcmp(name, UK_ELF_NOTE_NAME, sizeof(UK_ELF_NOTE_NAME)) == 0 &&
            nh.n_descsz == sizeof(struct uk_image_info)) {
            memcpy(out_info, desc, sizeof(*out_info));
            return 1;
        }
    }
    return 0;
}

int uk_elf_load(const uk_config_t *cfg, uk_vcpu_ctx_t *cpu0, uk_elf_loaded_t *out,
                char *err, uint64_t err_cap)
{
    uint64_t file_size = 0;
    uint8_t *file_buf = read_entire_file_utf8(cfg->kernel_path, &file_size, err, err_cap);
    if (!file_buf)
        return -1;

    uk_arena_t *arena = NULL;
    int rc = -1;

    if (file_size < sizeof(Elf64_Ehdr)) {
        uk_set_err(err, err_cap, "ELF file too small");
        goto cleanup;
    }

    Elf64_Ehdr eh;
    memcpy(&eh, file_buf, sizeof(eh));
    if (eh.e_ident[0] != ELFMAG0 || eh.e_ident[1] != ELFMAG1 ||
        eh.e_ident[2] != ELFMAG2 || eh.e_ident[3] != ELFMAG3 ||
        eh.e_ident[4] != ELFCLASS64 || eh.e_ident[5] != ELFDATA2LSB) {
        uk_set_err(err, err_cap, "not a 64-bit little-endian ELF image");
        goto cleanup;
    }
    if (eh.e_type != ET_DYN || eh.e_machine != UK_ELF_MACHINE) {
        uk_set_err(err, err_cap, "expected PIE " UK_ARCH_NAME " ELF (got type=%u machine=%u)",
                   (unsigned)eh.e_type, (unsigned)eh.e_machine);
        goto cleanup;
    }
    if (eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 ||
        eh.e_phoff > file_size ||
        (uint64_t)eh.e_phnum * sizeof(Elf64_Phdr) > file_size - eh.e_phoff) {
        uk_set_err(err, err_cap, "invalid ELF program header table");
        goto cleanup;
    }

    const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(file_buf + eh.e_phoff);
    int found_note = 0;
    struct uk_image_info img_info;
    memset(&img_info, 0, sizeof(img_info));

    const Elf64_Phdr *dyn_ph = NULL;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (phdrs[i].p_type == PT_NOTE && !found_note) {
            found_note = parse_unkernel_note(file_buf, file_size, &phdrs[i], &img_info);
        } else if (phdrs[i].p_type == PT_DYNAMIC) {
            dyn_ph = &phdrs[i];
        }
    }

    if (!found_note) {
        uk_set_err(err, err_cap, "ELF missing .note.unkernel (struct uk_image_info)");
        goto cleanup;
    }
    if (img_info.runtime_abi_version != UK_RUNTIME_ABI_VERSION) {
        uk_set_err(err, err_cap, "runtime ABI mismatch: image=%u expected=%u",
                   img_info.runtime_abi_version, UK_RUNTIME_ABI_VERSION);
        goto cleanup;
    }
    if (img_info.device_abi_version != UK_DEVICE_ABI_VERSION) {
        uk_set_err(err, err_cap, "device ABI mismatch: image=%u expected=%u",
                   img_info.device_abi_version, UK_DEVICE_ABI_VERSION);
        goto cleanup;
    }
    if (img_info.arch != UK_IMAGE_ARCH) {
        uk_set_err(err, err_cap, "image arch mismatch: got %u expected " UK_ARCH_NAME "(%u)",
                   img_info.arch, UK_IMAGE_ARCH);
        goto cleanup;
    }
    if (img_info.thread_size < 16384U || (img_info.thread_size & (img_info.thread_size - 1U)) != 0) {
        uk_set_err(err, err_cap, "invalid image thread_size=%u", img_info.thread_size);
        goto cleanup;
    }
    uint32_t req_cpus = cfg->nr_cpus ? cfg->nr_cpus : 1U;
    /* A host ISA does not determine the guest ABI. The x86-64 emulator
     * build uses the same arm64 UAPI as an arm64 host. */
    if ((img_info.flags & UK_IMG_FLAG_NATIVE) &&
        !!(img_info.flags & UK_IMG_FLAG_USER_ABI_X64) !=
            (UK_IMAGE_ARCH == UK_ARCH_X86_64 && (img_info.flags & UK_IMG_FLAG_NO_EMU))) {
        uk_set_err(err, err_cap, "native syscall ABI mismatch for " UK_ARCH_NAME);
        goto cleanup;
    }
    if ((img_info.flags & UK_IMG_FLAG_NO_EMU) && !(cfg->flags & UK_CFG_FLAG_NATIVE_ONLY)) {
        uk_set_err(err, err_cap, "kernel has no emulator, use Native-Only or rebuild with KW_NATIVE_HYBRID=1");
        goto cleanup;
    }
    if (req_cpus > 1U && (img_info.flags & UK_IMG_FLAG_SMP) == 0) {
        uk_set_err(err, err_cap, "kernel image was not built with CONFIG_SMP (nr_cpus=%u)", req_cpus);
        goto cleanup;
    }

    if (cfg->dpdk && !(img_info.flags & UK_IMG_FLAG_DPDK)) {
        uk_set_err(err, err_cap, "kernel lacks CONFIG_KW_DPDK");
        goto cleanup;
    }
    if (cfg->memory_bytes < 0x40000ULL) {
        uk_set_err(err, err_cap, "arena size too small (%llu bytes)", (unsigned long long)cfg->memory_bytes);
        goto cleanup;
    }
    if (cfg->memory_bytes > UK_MAX_MEMORY_BYTES) {
        uk_set_err(err, err_cap, "arena size exceeds %llu GiB per-VM limit (%llu bytes)",
                   (unsigned long long)(UK_MAX_MEMORY_BYTES >> 30), (unsigned long long)cfg->memory_bytes);
        goto cleanup;
    }

    uint64_t max_non_rw_end = 0x10000ULL;
    uint64_t max_load_end   = 0x10000ULL;

    /* Segment permissions follow host pages. Guest pages stay 4 KiB. */
#ifdef _WIN32
    const uint64_t page = 4096;
#else
    const uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    if (!page || page > 65536 || (page & (page - 1))) {
        uk_set_err(err, err_cap, "unsupported host page size");
        goto cleanup;
    }
#endif
    /* PT_LOAD entries are ordered by virtual address. No host page can
     * belong to two segments with different final permissions. */
    int valid_entry = 0;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
            continue;
        if (ph->p_vaddr < 0x10000ULL) {
            uk_set_err(err, err_cap, "PT_LOAD vaddr 0x%llx overlaps 64 KiB Guard page",
                       (unsigned long long)ph->p_vaddr);
            goto cleanup;
        }
        if (ph->p_filesz > ph->p_memsz ||
            ph->p_offset > file_size || ph->p_filesz > file_size - ph->p_offset ||
            ph->p_vaddr > cfg->memory_bytes || ph->p_memsz > cfg->memory_bytes - ph->p_vaddr) {
            uk_set_err(err, err_cap, "PT_LOAD segment out of bounds (vaddr=0x%llx memsz=0x%llx)",
                       (unsigned long long)ph->p_vaddr, (unsigned long long)ph->p_memsz);
            goto cleanup;
        }

        uint64_t seg_end = align_up(ph->p_vaddr + ph->p_memsz, page);
        if ((ph->p_vaddr & (page - 1)) || seg_end > cfg->memory_bytes) {
            uk_set_err(err, err_cap, "PT_LOAD incompatible with host page size %llu",
                       (unsigned long long)page);
            goto cleanup;
        }

        if (ph->p_vaddr < max_load_end || (ph->p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) {
            uk_set_err(err, err_cap, "overlapping, unordered or writable executable PT_LOAD");
            goto cleanup;
        }
        if ((ph->p_flags & PF_X) && eh.e_entry >= ph->p_vaddr &&
            eh.e_entry - ph->p_vaddr < ph->p_filesz) {
#if defined(__aarch64__)
            valid_entry = (eh.e_entry & 3) == 0;
#else
            valid_entry = 1;
#endif
        }
        if (seg_end > max_load_end)
            max_load_end = seg_end;
        if ((ph->p_flags & PF_W) == 0 && seg_end > max_non_rw_end)
            max_non_rw_end = seg_end;
    }

    if (!valid_entry) {
        uk_set_err(err, err_cap, "invalid ELF entry point");
        goto cleanup;
    }

    /* Only RAM beyond the validated image may use a different page size. */
    arena = uk_arena_alloc(cfg, img_info.thread_size, max_load_end, err, err_cap);
    if (!arena)
        goto cleanup;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD || !ph->p_memsz)
            continue;
        memcpy(arena->base + ph->p_vaddr, file_buf + ph->p_offset, (size_t)ph->p_filesz);
        if (ph->p_memsz > ph->p_filesz)
            memset(arena->base + ph->p_vaddr + ph->p_filesz, 0,
                   (size_t)(ph->p_memsz - ph->p_filesz));
    }

    /* Apply ELF relocations from PT_DYNAMIC */
    if (dyn_ph) {
        if ((dyn_ph->p_vaddr & 7) || dyn_ph->p_memsz % sizeof(Elf64_Dyn) ||
            !in_data_segment(phdrs, eh.e_phnum, dyn_ph->p_vaddr, dyn_ph->p_memsz)) {
            uk_set_err(err, err_cap, "PT_DYNAMIC out of bounds");
            goto cleanup;
        }

        uint64_t rela_va = 0, rela_sz = 0, rela_ent = sizeof(Elf64_Rela);
        uint64_t symtab_va = 0, jmprel_va = 0, pltrelsz = 0;

        const Elf64_Dyn *dyn = (const Elf64_Dyn *)(arena->base + dyn_ph->p_vaddr);
        uint64_t max_dyn = dyn_ph->p_memsz / sizeof(Elf64_Dyn);
        for (uint64_t i = 0; i < max_dyn && dyn[i].d_tag != DT_NULL; i++) {
            switch (dyn[i].d_tag) {
            case DT_RELA:     rela_va   = dyn[i].d_val; break;
            case DT_RELASZ:   rela_sz   = dyn[i].d_val; break;
            case DT_RELAENT:  rela_ent  = dyn[i].d_val; break;
            case DT_SYMTAB:   symtab_va = dyn[i].d_val; break;
            case DT_JMPREL:   jmprel_va = dyn[i].d_val; break;
            case DT_PLTRELSZ: pltrelsz  = dyn[i].d_val; break;
            default: break;
            }
        }

        if (jmprel_va != 0 || pltrelsz != 0) {
            uk_set_err(err, err_cap, "unexpected PLT relocations in freestanding ELF (DT_PLTRELSZ=%llu)",
                       (unsigned long long)pltrelsz);
            goto cleanup;
        }

        if (rela_sz > 0) {
            if (rela_ent != sizeof(Elf64_Rela) || rela_sz % rela_ent || (rela_va & 7) ||
                !in_data_segment(phdrs, eh.e_phnum, rela_va, rela_sz)) {
                uk_set_err(err, err_cap, "invalid DT_RELA table");
                goto cleanup;
            }
            uint64_t count = rela_sz / rela_ent;
            const Elf64_Rela *relas = (const Elf64_Rela *)(arena->base + rela_va);
            uint64_t base_va = (uint64_t)(uintptr_t)arena->base;

            for (uint64_t i = 0; i < count; i++) {
                uint32_t rtype = ELF64_R_TYPE(relas[i].r_info);
                uint32_t rsym  = ELF64_R_SYM(relas[i].r_info);
                uint64_t roff  = relas[i].r_offset;

                if (rtype == UK_R_NONE)
                    continue;
                if (!in_data_segment(phdrs, eh.e_phnum, roff, sizeof(uint64_t))) {
                    uk_set_err(err, err_cap, "relocation offset 0x%llx out of bounds",
                               (unsigned long long)roff);
                    goto cleanup;
                }

                uint64_t value;
                if (rtype == UK_R_RELATIVE) {
                    value = base_va + (uint64_t)relas[i].r_addend;
                } else if (rtype == UK_R_GLOB_DAT) {
                    if (!symtab_va) {
                        uk_set_err(err, err_cap, "GLOB_DAT without DT_SYMTAB");
                        goto cleanup;
                    }
                    uint64_t sym_off = symtab_va + (uint64_t)rsym * sizeof(Elf64_Sym);
                    if (sym_off < symtab_va || (sym_off & 7) ||
                        !in_data_segment(phdrs, eh.e_phnum, sym_off, sizeof(Elf64_Sym))) {
                        uk_set_err(err, err_cap, "symbol index %u out of bounds", rsym);
                        goto cleanup;
                    }
                    const Elf64_Sym *sym = (const Elf64_Sym *)(arena->base + sym_off);
                    if (sym->st_shndx == SHN_UNDEF) {
                        if (ELF64_ST_BIND(sym->st_info) == STB_WEAK) {
                            value = 0;
                        } else {
                            uk_set_err(err, err_cap, "undefined non-weak symbol #%u in ELF", rsym);
                            goto cleanup;
                        }
                    } else {
                        value = base_va + sym->st_value;
                    }
#if defined(__aarch64__)
                    /* R_AARCH64_GLOB_DAT is S + A. x86-64 uses S. */
                    value += (uint64_t)relas[i].r_addend;
#endif
                } else {
                    uk_set_err(err, err_cap, "unsupported ELF relocation type %u at 0x%llx",
                               rtype, (unsigned long long)roff);
                    goto cleanup;
                }
                memcpy(arena->base + roff, &value, sizeof(value));
            }
        }
    }

    /* Apply strict per-segment page protections (RX / RO / RW) */
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
            continue;
        uint64_t seg_start = ph->p_vaddr & ~(page - 1);
        uint64_t seg_end   = align_up(ph->p_vaddr + ph->p_memsz, page);
#ifdef _WIN32
        DWORD prot;
        if (ph->p_flags & PF_W) {
            if (seg_start < max_non_rw_end) {
                uk_set_err(err, err_cap, "writable PT_LOAD 0x%llx overlaps non-writable range < 0x%llx",
                           (unsigned long long)seg_start, (unsigned long long)max_non_rw_end);
                goto cleanup;
            }
            prot = PAGE_READWRITE;
        } else if (ph->p_flags & PF_X) {
            prot = PAGE_EXECUTE_READ;
        } else {
            prot = PAGE_READONLY;
        }
        DWORD old_prot = 0;
        if (!VirtualProtect(arena->base + seg_start, (SIZE_T)(seg_end - seg_start), prot, &old_prot)) {
            uk_set_err(err, err_cap, "VirtualProtect(0x%llx..0x%llx, prot=0x%lx) failed: %lu",
                       (unsigned long long)seg_start, (unsigned long long)seg_end,
                       (unsigned long)prot, (unsigned long)GetLastError());
            goto cleanup;
        }
#else
        int prot;
        if (ph->p_flags & PF_W) {
            if (seg_start < max_non_rw_end) {
                uk_set_err(err, err_cap, "writable PT_LOAD 0x%llx overlaps non-writable range < 0x%llx",
                           (unsigned long long)seg_start, (unsigned long long)max_non_rw_end);
                goto cleanup;
            }
            prot = PROT_READ | PROT_WRITE;
        } else if (ph->p_flags & PF_X) {
#if defined(__aarch64__)
            __builtin___clear_cache((char *)arena->base + seg_start, (char *)arena->base + seg_end);
#endif
            prot = PROT_READ | PROT_EXEC;
        } else {
            prot = PROT_READ;
        }
        if (mprotect(arena->base + seg_start, (size_t)(seg_end - seg_start), prot) != 0) {
            uk_set_err(err, err_cap, "mprotect(0x%llx..0x%llx, prot=0x%x) failed: %s",
                       (unsigned long long)seg_start, (unsigned long long)seg_end,
                       prot, strerror(errno));
            goto cleanup;
        }
#endif
    }

    arena->rw_start = max_non_rw_end;

    rc = uk_boot_layout(cfg, cpu0, out, arena, img_info, eh.e_entry, max_load_end,
                        page, err, err_cap);
    arena = NULL;
cleanup:
    if (arena)
        uk_arena_unref(arena);
#ifdef _WIN32
    free(file_buf);
#else
    munmap(file_buf, (size_t)file_size);
#endif
    return rc;
}
#endif

/* Consumes the arena reference on both success and failure. */
int uk_boot_layout(const uk_config_t *cfg, uk_vcpu_ctx_t *cpu0, uk_elf_loaded_t *out,
                   uk_arena_t *arena, struct uk_image_info img_info, uint64_t entry,
                   uint64_t max_load_end, uint64_t page, char *err, uint64_t err_cap)
{
    uint8_t *initrd_file_buf = NULL;
    uint64_t initrd_file_size = 0;
    int rc = -1;

    /* Lay out cmdline, optional initrd, uk_boot_info, and CPU 0 initial boot stack */
    uint64_t cursor = align_up(max_load_end, 4096ULL);

    uint64_t cmdline_gpa = 0;
    if (cfg->cmdline && cfg->cmdline[0] != '\0') {
        size_t clen = strlen(cfg->cmdline) + 1;
        if (cursor > arena->size || clen > arena->size - cursor) {
            uk_set_err(err, err_cap, "arena too small for cmdline");
            goto cleanup;
        }
        cmdline_gpa = cursor;
        memcpy(arena->base + cmdline_gpa, cfg->cmdline, clen);
        cursor = align_up(cursor + clen, 64ULL);
    }

    int native_only = (cfg->flags & UK_CFG_FLAG_NATIVE_ONLY) != 0;
    uint64_t initrd_gpa = 0;
    uint64_t initrd_size = 0;
    uint64_t boot_spec_gpa = 0;
    uint64_t boot_spec_size = 0;
    const uint8_t *initrd_src = NULL;
    if (cfg->boot_spec_len) {
        if (!cfg->boot_spec || cfg->boot_spec_len > 65536 ||
            cfg->boot_spec[cfg->boot_spec_len - 1] != 0) {
            uk_set_err(err, err_cap, "invalid boot specification");
            goto cleanup;
        }
        cursor = align_up(cursor, 4096ULL);
        if (cursor > arena->size || cfg->boot_spec_len > arena->size - cursor) {
            uk_set_err(err, err_cap, "arena too small for boot specification");
            goto cleanup;
        }
        boot_spec_gpa = cursor;
        boot_spec_size = cfg->boot_spec_len;
        memcpy(arena->base + cursor, cfg->boot_spec, (size_t)boot_spec_size);
        cursor = align_up(cursor + boot_spec_size, 4096ULL);
    }
    if (!native_only) {
        if (cfg->initrd_bytes && cfg->initrd_len > 0) {
            initrd_src = cfg->initrd_bytes;
            initrd_size = cfg->initrd_len;
        } else if (cfg->initrd_path && cfg->initrd_path[0] != '\0') {
            initrd_file_buf = read_entire_file_utf8(cfg->initrd_path, &initrd_file_size, err, err_cap);
            if (!initrd_file_buf)
                goto cleanup;
            initrd_src = initrd_file_buf;
            initrd_size = initrd_file_size;
        }
        if (initrd_src && initrd_size > 0) {
            cursor = align_up(cursor, 4096ULL);
            if (cursor > arena->size || initrd_size > arena->size - cursor) {
                uk_set_err(err, err_cap, "arena too small for initrd (%llu bytes)",
                           (unsigned long long)initrd_size);
                goto cleanup;
            }
            initrd_gpa = cursor;
            memcpy(arena->base + initrd_gpa, initrd_src, (size_t)initrd_size);
            cursor = align_up(cursor + initrd_size, 4096ULL);
        }
    }

    /* uk_boot_info */
    cursor = align_up(cursor, 64ULL);
    if (cursor > arena->size || sizeof(struct uk_boot_info) > arena->size - cursor) {
        uk_set_err(err, err_cap, "arena too small for uk_boot_info");
        goto cleanup;
    }
    uint64_t boot_info_gpa = cursor;
    cursor = align_up(cursor + sizeof(struct uk_boot_info), (uint64_t)img_info.thread_size);

    /* CPU 0 stack, aligned relative to the arena */
    if (cursor > arena->size || (uint64_t)img_info.thread_size > arena->size - cursor) {
        uk_set_err(err, err_cap, "arena too small for CPU 0 boot stack");
        goto cleanup;
    }
    uint64_t boot_stack_base_gpa = cursor;
    uint64_t boot_stack_top_gpa  = boot_stack_base_gpa + img_info.thread_size;
    memset(arena->base + boot_stack_base_gpa, 0, img_info.thread_size);

    /* Stack bottom layout: +0x00 STACK_END_MAGIC, +0x08 task_struct*, +0x10 native canary */
    *(uint64_t *)(arena->base + boot_stack_base_gpa + 0x00) = 0x57AC6E9DULL;
    *(uint64_t *)(arena->base + boot_stack_base_gpa + 0x08) = 0ULL;
    *(uint64_t *)(arena->base + boot_stack_base_gpa + 0x10) = 0xD1CEB007CAFEBABEULL;

    struct uk_boot_info *bi = (struct uk_boot_info *)(arena->base + boot_info_gpa);
    memset(bi, 0, sizeof(*bi));
    bi->runtime_abi_version = UK_RUNTIME_ABI_VERSION;
    if (cfg->dpdk) {
        bi->dpdk_workers = (uint32_t)cfg->dpdk->workers;
        bi->dpdk_ports = cfg->dpdk->ports;
        for (unsigned i = 0; i < bi->dpdk_ports; i++) {
            bi->dpdk_rx_workers[i] = (uint16_t)cfg->dpdk->rx_workers[i];
            bi->dpdk_tx_workers[i] = (uint16_t)cfg->dpdk->tx_workers[i];
        }
    }
    bi->struct_size         = sizeof(*bi);
    bi->nr_cpus             = cfg->nr_cpus ? cfg->nr_cpus : 1U;
    if (native_only)
        bi->flags |= UK_BOOT_FLAG_NATIVE_ONLY;
#ifdef UK_IOS
    if ((img_info.flags & UK_IMG_FLAG_PAGE_REPORTING) &&
        !(cfg->flags & UK_CFG_FLAG_NO_PAGE_REPORTING)) {
        bi->flags |= UK_BOOT_FLAG_PAGE_REPORTING;
        /* By late_initcall Linux has switched off the loader stack and
         * may return the unpacked initrd and bootstrap pages to the buddy. */
        arena->report_start = align_up(max_load_end, page);
    }
#endif
    bi->arena_base          = (uint64_t)(uintptr_t)arena->base;
    bi->ram_size            = arena->size;
    bi->initrd_gpa          = initrd_gpa;
    bi->initrd_size         = initrd_size;
    bi->cmdline_gpa         = cmdline_gpa;
    bi->host_vcpu           = (uint64_t)(uintptr_t)cpu0;
    bi->host_page_size      = page;
    bi->yield_entry         = (uint64_t)(uintptr_t)&uk_arch_yield;
    bi->boot_spec_gpa       = boot_spec_gpa;
    bi->boot_spec_size      = boot_spec_size;

    out->arena             = arena;
    out->entry_va          = (uint64_t)(uintptr_t)arena->base + entry;
    out->boot_info_va      = (uint64_t)(uintptr_t)arena->base + boot_info_gpa;
    out->boot_stack_top_va = (uint64_t)(uintptr_t)arena->base + boot_stack_top_gpa;
    out->image_info        = img_info;
    arena = NULL; /* transferred ownership to out->arena */
    rc = 0;

cleanup:
    if (arena)
        uk_arena_unref(arena);
#ifdef _WIN32
    free(initrd_file_buf);
#else
    if (initrd_file_buf)
        munmap(initrd_file_buf, (size_t)initrd_file_size);
#endif
    return rc;
}
