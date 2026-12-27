/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_PATHS_H
#define UKN_GUEST_PATHS_H

/* One or two NUL-terminated names at offsets 0 and PATH_MAX, in argument
 * order. No pathname is resolved here. utimensat's optional pair of
 * timespecs follows both name slots. The reply reuses the payload.
 */
static bool guest_path_call(struct binding *b, struct ukn_slot *slot, u32 nr,
			    const unsigned long *args, long *result)
{
	int first = -1, second = -1, out = -1;
	struct file *dir1 = NULL, *dir2 = NULL;
	unsigned int limit = 0;
	bool fixed_out = false, stat_path = false;
	struct ukn_response resp;
	u32 input_len = 0;
	int err = 0;

	switch (nr) {
#ifdef CONFIG_X86_64
	case __NR_stat:
	case __NR_lstat:
		first = 0;
		out = 1;
		limit = sizeof(struct stat);
		stat_path = fixed_out = true;
		break;
	case __NR_readlink:
		first = 0;
		out = 1;
		limit = min_t(u32, args[2], PATH_MAX);
		break;
	case __NR_link:
	case __NR_rename:
	case __NR_symlink:
		first = 0;
		second = 1;
		break;
	case __NR_access:
	case __NR_chmod:
	case __NR_chown:
	case __NR_lchown:
	case __NR_mkdir:
	case __NR_mknod:
	case __NR_rmdir:
	case __NR_unlink:
#endif
	case __NR_chdir:
	case __NR_truncate:
	case __NR_umount2:
		first = 0;
		break;
	case __NR_newfstatat:
		first = 1;
		out = 2;
		limit = sizeof(struct stat);
		stat_path = fixed_out = true;
		break;
	case __NR_statx:
		first = 1;
		out = 4;
		limit = sizeof(struct statx);
		fixed_out = true;
		break;
	case __NR_statfs:
	case __NR_fstatfs:
		if (nr == __NR_statfs)
			first = 0;
		out = 1;
		limit = 120; /* Linux LP64 struct statfs */
		fixed_out = true;
		break;
	case __NR_readlinkat:
		first = 1;
		out = 2;
		limit = min_t(u32, args[3], PATH_MAX);
		break;
	case __NR_symlinkat:
		first = 0;
		second = 2;
		break;
	case __NR_linkat:
	case __NR_renameat:
	case __NR_renameat2:
		first = 1;
		second = 3;
		break;
	case __NR_faccessat:
	case __NR_faccessat2:
	case __NR_fchmodat:
	case __NR_fchmodat2:
	case __NR_fchownat:
	case __NR_mkdirat:
	case __NR_mknodat:
	case __NR_unlinkat:
	case __NR_utimensat:
		first = 1;
		break;
	case __NR_getcwd:
		out = 0;
		limit = min_t(u32, args[1], PATH_MAX);
		break;
	case __NR_fchdir:
	case __NR_fchmod:
	case __NR_fchown:
		dir1 = guest_file(b, args[0]);
		if (!dir1)
			err = -EBADF;
		break;
	case __NR_umask:
		break;
	default:
		return false;
	}

	if (first >= 0 && args[first]) {
		err = copy_bounded_path((char *)slot->data, PATH_MAX, args[first]);
		if (err >= 0) {
			input_len = err;
			err = 0;
		}
	}
	/* After a lookup miss glibc stats the directory and permanently drops
	 * it from the search path if it is absent. Use the same session pin.
	 */
	if (input_len && stat_path &&
	    (nr != __NR_newfstatat ||
	     !((u32)args[3] & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT)))) {
		const struct native_lib *lib = library_mapping(b->session, (char *)slot->data, true);

		if (lib) {
			*result = runtime_stat(&lib->dir, nr, args);
			return true;
		}
	}
	/* Single-snapshot AT_EMPTY_PATH dispatch for newfstatat (15.21). */
	if (!err && nr == __NR_newfstatat && (int)args[0] != AT_FDCWD &&
	    (args[3] & AT_EMPTY_PATH) &&
	    !((u32)args[3] & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT)) &&
	    (!args[1] || slot->data[0] == '\0')) {
		struct runtime_fd *entry = NULL;
		struct file *file = published_file(b, args[0], &entry);

		if (!file) {
			*result = -EBADF;
			return true;
		}
		if (entry) {
			*result = runtime_stat(&file->f_path, nr, args);
			fput(file);
			put_runtime_fd(entry);
			return true;
		}
		if (!is_placeholder(b->session, file)) {
			fput(file);
			*result = -EBADF;
			return true;
		}
		dir1 = file;
	}
	if (!err && second >= 0 && args[second]) {
		if (input_len < PATH_MAX)
			memset(slot->data + input_len, 0, PATH_MAX - input_len);
		err = copy_bounded_path((char *)slot->data + PATH_MAX, PATH_MAX, args[second]);
		if (err >= 0) {
			input_len = PATH_MAX + err;
			err = 0;
		}
	}
	/* Absolute names ignore their dirfd. Relative names must not see a
	 * Guest descriptor until its placeholder has been published.
	 */
	if (!err && !dir1 && ((first == 1 && (int)args[0] != AT_FDCWD &&
			       (!args[1] || slot->data[0] != '/')) || nr == __NR_fstatfs)) {
		dir1 = guest_file(b, args[0]);
		if (!dir1)
			err = -EBADF;
	}
	if (!err && second >= 2 && (int)args[second - 1] != AT_FDCWD &&
	    args[second] && slot->data[PATH_MAX] != '/') {
		dir2 = guest_file(b, args[second - 1]);
		if (!dir2)
			err = -EBADF;
	}
	if (!err && nr == __NR_utimensat && args[2]) {
		if (input_len < 2 * PATH_MAX)
			memset(slot->data + input_len, 0, 2 * PATH_MAX - input_len);
		if (copy_from_user(slot->data + 2 * PATH_MAX, (void __user *)args[2],
				   2 * sizeof(struct __kernel_timespec)))
			err = -EFAULT;
		else
			input_len = 2 * PATH_MAX + 2 * sizeof(struct __kernel_timespec);
	}
	if (!err)
		err = exchange_pull(b, UKN_SYSCALL, nr, 0, input_len, &resp);
	if (!err && resp.action != UKN_RETURN)
		err = -EPROTO;
	if (!err) {
		if (resp.result < 0) {
			if (resp.len)
				err = -EPROTO;
		} else if (out < 0) {
			if (resp.len)
				err = -EPROTO;
		} else if (fixed_out) {
			if (resp.result || resp.arg != out || resp.len != limit)
				err = -EPROTO;
		} else {
			if ((nr == __NR_getcwd && !resp.result) ||
			    resp.result > limit || resp.len != resp.result ||
			    (resp.len && resp.arg != out))
				err = -EPROTO;
		}
		if (!err && resp.len && copy_to_user((void __user *)args[out], slot->data, resp.len))
			err = -EFAULT;
	}
	if (dir1)
		fput(dir1);
	if (dir2)
		fput(dir2);
	*result = err ? err : resp.result;
	return true;
}

static long guest_mount(struct binding *b, struct ukn_slot *slot,
			const unsigned long *args)
{
	struct ukn_mount_hdr *hdr = (struct ukn_mount_hdr *)slot->data;
	struct ukn_response resp;
	u32 off = sizeof(*hdr);
	int err;

	BUILD_BUG_ON(sizeof(*hdr) != 32);
	memset(hdr, 0, sizeof(*hdr));
	hdr->flags = args[3];
	if (args[0]) {
		err = copy_bounded_path((char *)slot->data + off,
					min_t(size_t, PATH_MAX, UKN_DATA_SIZE - off), args[0]);
		if (err < 0)
			return err;
		hdr->src_len = err;
		off += err;
	}
	if (args[1]) {
		err = copy_bounded_path((char *)slot->data + off,
					min_t(size_t, PATH_MAX, UKN_DATA_SIZE - off), args[1]);
		if (err < 0)
			return err;
		hdr->tgt_len = err;
		off += err;
	}
	if (args[2]) {
		err = copy_bounded_path((char *)slot->data + off,
					min_t(size_t, 256, UKN_DATA_SIZE - off), args[2]);
		if (err < 0)
			return err;
		hdr->type_len = err;
		off += err;
	}
	if (args[4]) {
		err = copy_bounded_path((char *)slot->data + off,
					min_t(size_t, PAGE_SIZE, UKN_DATA_SIZE - off), args[4]);
		if (err < 0)
			return err;
		hdr->data_len = err;
		off += err;
	}
	err = exchange_pull(b, UKN_SYSCALL, __NR_mount, 0, off, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.len || resp.result > 0)
		return -EPROTO;
	return resp.result;
}

#endif
