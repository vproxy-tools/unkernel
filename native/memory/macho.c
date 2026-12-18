/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include "internal.h"
#include "kernel_image.h"
#include <mach-o/dyld.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE_BYTES 16384ULL
#define DATA_END ((UK_IMAGE_FILE_END + PAGE_BYTES - 1) & -PAGE_BYTES)
#define IMAGE_LIMIT ((UK_IMAGE_END + PAGE_BYTES - 1) & -PAGE_BYTES)

struct relocation { uint64_t dst, type, addend; };

static int segment(const struct segment_command_64 *s, const char *name, uint64_t va,
                   uint64_t size, uint64_t off, uint64_t bytes, int prot)
{
    return !strncmp(s->segname, name, sizeof(s->segname)) &&
           s->vmaddr == va && s->vmsize == size && s->fileoff == off &&
           s->filesize == bytes && s->maxprot == prot && s->initprot == prot;
}

/* Never look up kernel symbols. dyld may truncate a 4 GiB LINKEDIT offset. */
int uk_macho_matches(const void *header)
{
    static const uint8_t uuid[16] = UK_IMAGE_UUID;
    const struct mach_header_64 *h = header;
    if (!h || h->magic != MH_MAGIC_64 || h->cputype != CPU_TYPE_ARM64 ||
        h->filetype != MH_DYLIB || h->sizeofcmds > PAGE_BYTES - sizeof(*h))
        return 0;
    const uint8_t *p = (const uint8_t *)(h + 1), *end = p + h->sizeofcmds;
    unsigned ids = 0, segments = 0;
    for (unsigned i = 0; i < h->ncmds; ++i) {
        const struct load_command *cmd = (const void *)p;
        if ((size_t)(end - p) < sizeof(*cmd) || cmd->cmdsize < sizeof(*cmd) ||
            cmd->cmdsize > end - p || cmd->cmdsize % 8)
            return 0;
        if (cmd->cmd == LC_UUID) {
            const struct uuid_command *u = (const void *)p;
            if (cmd->cmdsize != sizeof(*u) || memcmp(u->uuid, uuid, 16))
                return 0;
            ids++;
        } else if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *s = (const void *)p;
            if (cmd->cmdsize < sizeof(*s) ||
                cmd->cmdsize != sizeof(*s) + s->nsects * sizeof(struct section_64))
                return 0;
            switch (segments++) {
            case 0:
                if (!segment(s, "__TEXT", 0, UK_IMAGE_RO, 0, UK_IMAGE_RO, 5))
                    return 0;
                break;
            case 1:
                if (!segment(s, "__DATA", UK_IMAGE_RO, UK_IMAGE_CAPACITY - UK_IMAGE_RO,
                             UK_IMAGE_RO, DATA_END - UK_IMAGE_RO, 3))
                    return 0;
                break;
            case 2:
                /* Signing changes LINKEDIT size, never its start or permissions. */
                if (!s->filesize || s->filesize > s->vmsize ||
                    !segment(s, "__LINKEDIT", UK_IMAGE_CAPACITY, s->vmsize,
                             DATA_END, s->filesize, 1))
                    return 0;
                break;
            default:
                return 0;
            }
        }
        p += cmd->cmdsize;
    }
    return ids == 1 && segments == 3 && p == end;
}

static uint8_t *find_image(const char *path)
{
    char wanted[PATH_MAX], actual[PATH_MAX];
    if (!realpath(path, wanted))
        return NULL;
    for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !realpath(name, actual) || strcmp(actual, wanted))
            continue;
        const void *h = _dyld_get_image_header(i);
        return uk_macho_matches(h) ? (uint8_t *)h : NULL;
    }
    return NULL;
}

int uk_stack_aligned(uintptr_t base, uint32_t flags)
{
    return !(base % ((flags & UK_IMG_FLAG_REL_STACK) ? PAGE_BYTES : 65536));
}

static int valid_data(const uint8_t *base, struct uk_image_info *info)
{
    const uint32_t *note = (const void *)(base + UK_IMAGE_RO);
    if (note[0] != sizeof(UK_ELF_NOTE_NAME) || note[1] != sizeof(*info) ||
        note[2] != UK_ELF_NOTE_TYPE_INFO || memcmp(note + 3, UK_ELF_NOTE_NAME, note[0]))
        return 0;
    memcpy(info, note + 6, sizeof(*info));
    if (info->runtime_abi_version != UK_RUNTIME_ABI_VERSION ||
        info->device_abi_version != UK_DEVICE_ABI_VERSION || info->arch != UK_ARCH_AARCH64 ||
        info->thread_size != 65536 || info->flags != UK_IMAGE_FLAGS ||
        !uk_stack_aligned((uintptr_t)base, info->flags))
        return 0;

    const struct relocation *rel = (const void *)(base + UK_IMAGE_RELA);
    if (UK_IMAGE_ENTRY < 65536 || UK_IMAGE_ENTRY >= UK_IMAGE_RO || UK_IMAGE_ENTRY % 4 ||
        UK_IMAGE_RELA != UK_IMAGE_RO + 48 ||
        UK_IMAGE_COUNT > (UK_IMAGE_RW - UK_IMAGE_RELA) / sizeof(*rel))
        return 0;
    for (size_t i = 0; i < UK_IMAGE_COUNT; ++i) {
        if (rel[i].type != 1027 || rel[i].dst % 8 ||
            rel[i].dst < UK_IMAGE_RELA + UK_IMAGE_COUNT * sizeof(*rel) ||
            rel[i].dst > UK_IMAGE_FILE_END - 8 ||
            rel[i].addend < 65536 || rel[i].addend >= UK_IMAGE_CAPACITY)
            return 0;
    }
    return 1;
}

/* Protected by the exclusive arena registration. dyld retains the image,
 * including its dirty data, across VM destruction and failed boot attempts. */
static int reset_image(uint8_t *base, uint64_t size)
{
    static uint8_t *initial;
    static uint64_t previous;
    if (!initial) {
        initial = malloc(DATA_END - UK_IMAGE_RO);
        if (!initial)
            return -1;
        memcpy(initial, base + UK_IMAGE_RO, DATA_END - UK_IMAGE_RO);
    } else {
        if (mprotect(base + UK_IMAGE_RO, UK_IMAGE_RW - UK_IMAGE_RO, PROT_READ | PROT_WRITE))
            return -1;
        memcpy(base + UK_IMAGE_RO, initial, DATA_END - UK_IMAGE_RO);
        uint8_t *tail = base + DATA_END;
        uint64_t limit = previous > size ? previous : size;
        if (mmap(tail, limit - DATA_END, PROT_READ | PROT_WRITE,
                 MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0) != tail)
            return -1;
    }
    previous = size;
    return 0;
}

/* The last owner has left. Drop the anonymous pages even if the app
 * remains stopped. reset_image replaces this whole range before reuse. */
void uk_macho_discard(uk_arena_t *a)
{
    uint8_t *tail = a->base + DATA_END;
    size_t size = a->size - DATA_END;
    if (mmap(tail, size, PROT_NONE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0) != tail)
        mprotect(tail, size, PROT_NONE);
}

int uk_macho_load(const uk_config_t *cfg, uk_vcpu_ctx_t *cpu0, uk_elf_loaded_t *out,
                  char *err, uint64_t err_cap)
{
    uint64_t size = cfg->memory_bytes;
    if (getpagesize() != PAGE_BYTES || size % PAGE_BYTES || size > UK_IMAGE_CAPACITY ||
        size < (64ULL << 20) || size < IMAGE_LIMIT ||
        (cfg->nr_cpus > 1 && !(UK_IMAGE_FLAGS & UK_IMG_FLAG_SMP))) {
        uk_set_err(err, err_cap, "unsupported signed kernel RAM or CPU configuration");
        return -1;
    }
    uint8_t *base = find_image(cfg->kernel_path);
    if (!base) {
        uk_set_err(err, err_cap, "signed kernel path, identity or segment mismatch");
        return -1;
    }
    uk_arena_t *a = uk_arena_borrow(base, size, UK_IMAGE_RW, err, err_cap);
    if (!a)
        return -1;
    struct uk_image_info info;
    if (!valid_data(base, &info)) {
        uk_set_err(err, err_cap, "invalid signed kernel note, alignment or relocations");
        goto fail;
    }
    if (reset_image(base, size))
        goto protect_error;
    if (size < UK_IMAGE_CAPACITY && mprotect(base + size, UK_IMAGE_CAPACITY - size, PROT_NONE))
        goto protect_error;
    const struct relocation *rel = (const void *)(base + UK_IMAGE_RELA);
    for (size_t i = 0; i < UK_IMAGE_COUNT; ++i)
        *(uint64_t *)(base + rel[i].dst) = (uintptr_t)base + rel[i].addend;
    if (mprotect(base + UK_IMAGE_RO, UK_IMAGE_RW - UK_IMAGE_RO, PROT_READ))
        goto protect_error;
    return uk_boot_layout(cfg, cpu0, out, a, info, UK_IMAGE_ENTRY, IMAGE_LIMIT, PAGE_BYTES,
                          err, err_cap);

protect_error:
    uk_set_err(err, err_cap, "cannot protect signed kernel memory");
fail:
    uk_arena_unref(a);
    return -1;
}
