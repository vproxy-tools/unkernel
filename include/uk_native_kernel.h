/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Shared kernel-side validation helpers for Host module and Guest kernel. */
#pragma once

#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <uk_native.h>

enum ukn_clone_kind {
	UKN_CLONE_PROCESS = 1,
	UKN_CLONE_THREAD = 2,
};

/* Classify validated legacy clone flags (including exit signal in CSIGNAL).
 * Processes never share VM (without vfork), files, fs or sighand.
 */
static inline int ukn_clone_classify(u64 flags)
{
	const u64 thread_req = CLONE_VM | CLONE_FS | CLONE_FILES |
			       CLONE_SIGHAND | CLONE_THREAD;
	const u64 thread_ok = thread_req | CLONE_SYSVSEM | CLONE_SETTLS |
			      CLONE_PARENT_SETTID | CLONE_CHILD_SETTID |
			      CLONE_CHILD_CLEARTID | CLONE_DETACHED;
	const u64 proc_ok = CLONE_VM | CLONE_VFORK | CLONE_SYSVSEM |
			    CLONE_SETTLS | CLONE_PARENT_SETTID |
			    CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID |
			    CLONE_UNTRACED | CSIGNAL;

	if ((flags & CLONE_THREAD) && !(flags & CLONE_SIGHAND))
		return -EINVAL;
	if ((flags & CLONE_SIGHAND) && !(flags & CLONE_VM))
		return -EINVAL;
	if (flags & CLONE_THREAD) {
		if ((flags & thread_req) != thread_req || (flags & ~thread_ok))
			return -EOPNOTSUPP;
		return UKN_CLONE_THREAD;
	}
	if ((flags & CSIGNAL) != SIGCHLD || (flags & ~proc_ok))
		return -EOPNOTSUPP;
	if ((flags & CLONE_VM) && !(flags & CLONE_VFORK))
		return -EOPNOTSUPP;
	return UKN_CLONE_PROCESS;
}

/* Validate ELF64 header, program headers and optional PT_INTERP.
 * When allow_any_abs_interp is true (Native-Only with confined rootfs_path),
 * any well-formed absolute PT_INTERP path starting with '/' is permitted.
 */
static inline int ukn_validate_elf_ex(struct file *file, const struct elf64_hdr *eh,
				      unsigned int arch, bool allow_interp,
				      bool allow_any_abs_interp)
{
	struct elf64_phdr *ph;
	char *name = NULL;
	loff_t pos;
	size_t bytes;
	ssize_t rc;
	int i, err = -ENOEXEC;

	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh->e_ident[EI_DATA] != ELFDATA2LSB ||
	    eh->e_machine != (arch == UKN_AARCH64 ? EM_AARCH64 : EM_X86_64) ||
	    (eh->e_type != ET_EXEC && eh->e_type != ET_DYN) ||
	    eh->e_phentsize != sizeof(*ph) || !eh->e_phnum ||
	    eh->e_phnum > 65536 / sizeof(*ph))
		return -ENOEXEC;

	bytes = eh->e_phnum * sizeof(*ph);
	if (eh->e_phoff > S64_MAX - bytes)
		return -ENOEXEC;
	ph = kmalloc(bytes, GFP_KERNEL);
	if (!ph)
		return -ENOMEM;
	pos = eh->e_phoff;
	rc = kernel_read(file, ph, bytes, &pos);
	if (rc != bytes) {
		err = rc < 0 ? rc : -ENOEXEC;
		goto out;
	}
	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_INTERP)
			continue;
		bytes = ph[i].p_filesz;
		if (name || bytes < 2 || bytes > PATH_MAX ||
		    ph[i].p_offset > S64_MAX - bytes)
			goto out;
		name = kmalloc(bytes, GFP_KERNEL);
		if (!name) {
			err = -ENOMEM;
			goto out;
		}
		pos = ph[i].p_offset;
		rc = kernel_read(file, name, bytes, &pos);
		if (rc != bytes) {
			err = rc < 0 ? rc : -ENOEXEC;
			goto out;
		}
		if (strnlen(name, bytes) != bytes - 1)
			goto out;
		if (!allow_interp ||
		    (allow_any_abs_interp ? name[0] != '/' : !ukn_interpreter(arch, name))) {
			err = -EACCES;
			goto out;
		}
	}
	err = 0;
out:
	kfree(name);
	kfree(ph);
	return err;
}

static inline int ukn_validate_elf(struct file *file, const struct elf64_hdr *eh,
				   unsigned int arch, bool allow_interp)
{
	return ukn_validate_elf_ex(file, eh, arch, allow_interp, false);
}
