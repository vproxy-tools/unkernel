/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_IMAGE_H
#define UKN_IMAGE_H

#include <linux/elf.h>
#include <linux/file.h>
#include <linux/fs.h>
#include "uk_native_kernel.h"

/*
 * The guest read the program headers through kwfilefs before submitting
 * the job. A duplicate file pins the inode across rename but cannot stop
 * an in-place rewrite. Repeat interpreter authorization under write denial
 * and keep the denial until Linux has installed the executable (or until
 * launcher exit). Never resolve the executable name again.
 */
static int ukn_check_image_ex(struct file *file, bool allow_interp,
			      bool allow_any_abs_interp)
{
	struct elf64_hdr eh;
	loff_t pos = 0;

	if (kernel_read(file, &eh, sizeof(eh), &pos) != sizeof(eh))
		return -ENOEXEC;
	return ukn_validate_elf_ex(file, &eh, APP_ARCH, allow_interp,
				   allow_any_abs_interp);
}

static int ukn_check_image(struct file *file, bool allow_interp)
{
	return ukn_check_image_ex(file, allow_interp, false);
}

static void ukn_unpin_image(struct file **image)
{
	struct file *file = *image;

	if (file) {
		*image = NULL;
		allow_write_access(file);
		fput(file);
	}
}

static int ukn_pin_image_ex(struct file **image, unsigned int fd,
			    bool allow_interp, bool allow_any_abs_interp)
{
	struct file *file = fget(fd);
	int err = -EACCES;

	if (!file)
		return -EBADF;
	if (S_ISREG(file_inode(file)->i_mode) && (file->f_mode & FMODE_READ) &&
	    !(file->f_mode & FMODE_WRITE))
		err = deny_write_access(file);
	if (err) {
		fput(file);
		return err;
	}
	*image = file;
	err = ukn_check_image_ex(file, allow_interp, allow_any_abs_interp);
	if (err)
		ukn_unpin_image(image);
	return err;
}

static int ukn_pin_image(struct file **image, unsigned int fd, bool allow_interp)
{
	return ukn_pin_image_ex(image, fd, allow_interp, false);
}

#endif
