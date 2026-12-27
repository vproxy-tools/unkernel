/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_RUNTIME_FILES_H
#define UKN_RUNTIME_FILES_H

#include <linux/seq_file.h>

/* Runtime mappings are private to one session, including in nested VMs.
 * Resolve the owner's directory once. No guest-supplied name can select
 * the host root, an unrelated directory or an arbitrary host file.
 */
static int add_native_lib(struct session *s, const struct ukn_native_lib __user *arg)
{
	struct ukn_native_lib cfg;
	struct native_lib *lib, *it;
	struct file *dir = NULL;
	int err;

	if (copy_from_user(&cfg, arg, sizeof(cfg)))
		return -EFAULT;
	if (cfg.dir_fd < -1 || cfg.reserved)
		return -EINVAL;
	if (cfg.dir_fd >= 0) {
		err = resolve_exec_file(cfg.dir_fd, &dir);
		if (err)
			return err;
		if (!S_ISDIR(file_inode(dir)->i_mode)) {
			fput(dir);
			return -ENOTDIR;
		}
	}
	lib = kzalloc(sizeof(*lib), GFP_KERNEL);
	if (!lib) {
		err = -ENOMEM;
		goto out;
	}
	lib->target = strndup_user(u64_to_user_ptr(cfg.target), PATH_MAX);
	if (IS_ERR(lib->target)) {
		err = PTR_ERR(lib->target);
		goto out;
	}
	err = -EINVAL;
	if (lib->target[0] != '/' || strpbrk(lib->target, ":;$") ||
	    (lib->target[1] ? lib->target[strlen(lib->target) - 1] == '/' : dir != NULL))
		goto fail;
	spin_lock(&s->lock);
	if (s->stopped || s->has_rootfs || s->member_count) {
		err = -EBUSY;
		goto unlock;
	}
	for (it = s->libraries; it; it = it->next) {
		if (!!it->dir.dentry == !!dir && !strcmp(it->target, lib->target)) {
			err = -EEXIST;
			goto unlock;
		}
	}
	if (dir) {
		lib->dir = dir->f_path;
		path_get(&lib->dir);
	}
	lib->next = s->libraries;
	smp_store_release(&s->libraries, lib);
	spin_unlock(&s->lock);
	err = 0;
	goto put;
unlock:
	spin_unlock(&s->lock);
fail:
	kfree(lib->target);
out:
	kfree(lib);
put:
	if (dir)
		fput(dir);
	return err;
}

static const struct native_lib *library_mapping(struct session *s, const char *name,
						 bool directory)
{
	const struct native_lib *lib = smp_load_acquire(&s->libraries);
	size_t len;

	if (!lib || *name != '/' || s->has_rootfs)
		return NULL;
	if (directory) {
		len = strlen(name);
		while (len && name[len - 1] == '/')
			len--;
	} else {
		const char *slash = strrchr(name, '/');

		if (!ukn_shared_object(slash + 1))
			return NULL;
		len = slash - name;
	}
	for (; lib; lib = lib->next)
		if (lib->dir.dentry && strlen(lib->target) == len && !memcmp(name, lib->target, len))
			return lib;
	return NULL;
}

/* Follow SONAME links within the pin. O_PATH avoids opening a FIFO or
 * device before checking its type. Reopen the checked path read-only.
 */
static struct file *open_mapped_library(const struct native_lib *lib,
					const char *name, u32 flags)
{
	struct file *pin, *file;
	struct dentry *d;
	int err;

	if (flags & ~(O_CLOEXEC | O_LARGEFILE | O_NOFOLLOW | O_NONBLOCK))
		return ERR_PTR(-EACCES);
	pin = file_open_root(&lib->dir, strrchr(name, '/') + 1,
			     O_PATH | (flags & O_NOFOLLOW), 0);
	if (IS_ERR(pin))
		return pin;
	d = pin->f_path.dentry;
	spin_lock(&d->d_lock);
	err = d->d_parent == lib->dir.dentry && pin->f_path.mnt == lib->dir.mnt &&
	      S_ISREG(file_inode(pin)->i_mode) && ukn_shared_object((const char *)d->d_name.name) ?
	      0 : -EACCES;
	spin_unlock(&d->d_lock);
	if (!err)
		err = inode_permission(mnt_idmap(pin->f_path.mnt), file_inode(pin),
				       MAY_OPEN | MAY_READ);
	file = err ? ERR_PTR(err) :
	       dentry_open(&pin->f_path, (flags & ~O_CLOEXEC) | O_LARGEFILE, current_cred());
	fput(pin);
	return file;
}

/* Exclusions apply only to automatic host lookups. Compare the loader's
 * requested path on a component boundary before following host symlinks.
 */
static bool library_excluded(struct session *s, const char *name)
{
	const struct native_lib *lib;

	for (lib = smp_load_acquire(&s->libraries); lib; lib = lib->next) {
		size_t len;

		if (lib->dir.dentry)
			continue;
		len = strlen(lib->target);
		if (!strncmp(name, lib->target, len) &&
		    (len == 1 || !name[len] || name[len] == '/'))
			return true;
	}
	return false;
}

/* The loader may use only a read-only regular file under a system library
 * name, before and after following links. The final permission check and
 * open operate on the same pinned path. dentry_open does not perform the
 * ordinary path-based open permission check itself.
 */
static struct file *open_library(const char *name, u32 flags)
{
	struct path path;
	struct file *file;
	struct inode *inode;
	char *buf, *resolved;
	int err;

	if (!ukn_runtime_path(APP_ARCH, name) ||
	    flags & ~(O_CLOEXEC | O_LARGEFILE | O_NOFOLLOW | O_NONBLOCK))
		return ERR_PTR(-EACCES);
	err = kern_path(name, flags & O_NOFOLLOW ? 0 : LOOKUP_FOLLOW, &path);
	if (err)
		return ERR_PTR(err);
	inode = d_inode(path.dentry);
	file = ERR_PTR(-ELOOP);
	if (S_ISLNK(inode->i_mode))
		goto out;
	file = ERR_PTR(-EACCES);
	if (!S_ISREG(inode->i_mode) || !uid_eq(inode->i_uid, GLOBAL_ROOT_UID) ||
	    (inode->i_mode & 0022))
		goto out;
	file = ERR_PTR(-ENOMEM);
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		goto out;
	resolved = d_path(&path, buf, PATH_MAX);
	err = IS_ERR(resolved) ? PTR_ERR(resolved) :
	      ukn_runtime_path(APP_ARCH, resolved) ? 0 : -EACCES;
	kfree(buf);
	if (!err)
		err = inode_permission(mnt_idmap(path.mnt), inode, MAY_OPEN | MAY_READ);
	file = err ? ERR_PTR(err) :
	       dentry_open(&path, (flags & ~O_CLOEXEC) | O_LARGEFILE, current_cred());
out:
	path_put(&path);
	return file;
}

/* Read the calling task's actual COW accounting. Never resolve a
 * guest-supplied name under the runtime owner's saved root.
 */
static struct file *open_self_smaps(struct session *session, const char *name, u32 flags)
{
	struct file *file;

	if (strcmp(name, "/proc/self/smaps") || !session->root->has_owner_root ||
	    flags & ~(O_CLOEXEC | O_LARGEFILE | O_NOFOLLOW | O_NONBLOCK))
		return ERR_PTR(-EACCES);
	file = file_open_root(&session->root->owner_root, "proc/self/smaps",
			      O_RDONLY | O_NOFOLLOW | O_LARGEFILE, 0);
	if (!IS_ERR(file) && (file_inode(file)->i_sb->s_magic != PROC_SUPER_MAGIC ||
			      file->f_op->read != seq_read)) {
		fput(file);
		return ERR_PTR(-EACCES);
	}
	return file;
}

static long install_runtime_file(struct binding *b, u32 nr, const unsigned long *args,
			    const char *name, const struct open_how *how,
				 const struct native_lib *lib)
{
	struct ukn_response resp;
	struct file *file;
	long ret;

	if (how->mode || how->resolve || how->flags > U32_MAX)
		file = ERR_PTR(-EOPNOTSUPP);
	else if (lib)
		file = open_mapped_library(lib, name, how->flags);
	else if (!strcmp(name, "/proc/self/smaps"))
		file = open_self_smaps(b->session, name, how->flags);
	else if (b->session->has_rootfs)
		file = ERR_PTR(-EACCES);
	else if (library_excluded(b->session, name))
		file = ERR_PTR(-ENOENT);
	else
		file = open_library(name, how->flags);
	if (IS_ERR(file)) {
		int err = exchange_scalar(b, UKN_HOST_RESULT, nr, PTR_ERR(file), &resp);

		return err ?: PTR_ERR(file);
	}
	ret = install_descriptor(b, nr, args, NULL, NULL, !!(how->flags & O_CLOEXEC), file);
	fput(file);
	return ret;
}

static long runtime_open(struct binding *b, struct ukn_slot *slot,
			 u32 nr, const unsigned long *args)
{
	bool open2 = nr == __NR_openat2;
	unsigned int index = nr == __NR_openat || open2 ? 1 : 0;
	struct open_how how = { };
	size_t prefix = open2 ? sizeof(how) : 0;
	struct ukn_response resp;
	const struct native_lib *lib = NULL;
	struct file *directory = NULL;
	const char *name = (const char *)slot->data + prefix;
	u32 input_len = 0;
	long result = 0;
	int err, len;

	/* Snapshot directly into slot->data + prefix. prepare_transfer rejects
	 * any PUSH on open calls, keeping this snapshot immutable across phases.
	 */
	BUILD_BUG_ON(sizeof(how) != 24 || sizeof(how) + PATH_MAX > UKN_DATA_SIZE);
	if (open2) {
		if (args[3] < sizeof(how))
			result = -EINVAL;
		else if (args[3] > PAGE_SIZE)
			result = -E2BIG;
		else
			result = copy_struct_from_user(&how, sizeof(how),
						       (void __user *)args[2], args[3]);
		if (result)
			goto request;
		memcpy(slot->data, &how, sizeof(how));
	} else {
		how.flags = (u32)args[index + 1];
#ifdef __NR_creat
		if (nr == __NR_creat)
			how.flags = O_CREAT | O_WRONLY | O_TRUNC;
#endif
	}
	len = copy_bounded_path((char *)slot->data + prefix, PATH_MAX, args[index]);
	if (len < 0) {
		result = len;
	} else {
		input_len = prefix + len;
		if (!(how.resolve & RESOLVE_IN_ROOT)) {
			lib = library_mapping(b->session, name, false);
			if (lib)
				result = UKN_OPEN_LIBRARY;
		}
		/* RESOLVE_IN_ROOT also interprets absolute names relative to
		 * dirfd. Guest VFS checks the directory type and constraints.
		 */
		if (index && name[0] && (name[0] != '/' || (how.resolve & RESOLVE_IN_ROOT)) &&
		    (int)args[0] != AT_FDCWD) {
			directory = guest_file(b, args[0]);
			if (!directory) {
				result = -EBADF;
				input_len = 0;
			}
		}
	}
request:
	err = exchange_pull(b, UKN_SYSCALL, nr, result, input_len, &resp);
	if (err)
		result = err;
	else if (resp.action == UKN_INSTALL_FD)
		result = install_descriptor(b, nr, args, NULL, NULL,
					    !!(how.flags & O_CLOEXEC), NULL);
	else if (resp.action == UKN_CONTINUE_REPORT)
		result = install_runtime_file(b, nr, args, name, &how, lib);
	else
		result = resp.result;
	if (directory)
		fput(directory);
	return result;
}

/* smaps exposes seq_read, not read_iter. Use the same iterator
 * implementation as seq_read for both scalar and vectored calls.
 */
static ssize_t runtime_read_iter(struct file *file, struct iov_iter *iter,
				 loff_t *pos, rwf_t flags)
{
	struct kiocb iocb;
	ssize_t ret;

	if (file->f_op->read != seq_read)
		return vfs_iter_read(file, iter, pos, flags);
	if (flags)
		return -EOPNOTSUPP;
	init_sync_kiocb(&iocb, file);
	iocb.ki_pos = *pos;
	ret = seq_read_iter(&iocb, iter);
	if (ret >= 0)
		*pos = iocb.ki_pos;
	return ret;
}

/* Use the native VFS with the held file. A second lookup by FD would
 * race close and could operate on an unrelated replacement file.
 */
static long runtime_read(struct file *file, u32 nr, const unsigned long *args,
			 struct stream_io *io)
{
	/* Both LP64 ABIs carry all 64 offset bits in argument 3. The v2
	 * variants use offset -1 for the shared position and flags in 5.
	 */
	loff_t pos = args[3];
	rwf_t flags = nr == __NR_preadv2 ? args[5] : 0;
	bool at_pos = nr == __NR_pread64 || nr == __NR_preadv ||
		      (nr == __NR_preadv2 && pos != -1);
	long result;

	if (at_pos) {
		if (pos < 0)
			return -EINVAL;
		if (!(file->f_mode & FMODE_PREAD))
			return -ESPIPE;
	}
	result = prepare_stream(io, nr, args);
	if (result < 0)
		return result;
	iov_iter_truncate(&io->iter, MAX_RW_COUNT);
	if (at_pos)
		return runtime_read_iter(file, &io->iter, &pos, flags);
	mutex_lock(&file->f_pos_lock);
	pos = file->f_pos;
	result = runtime_read_iter(file, &io->iter, &pos, flags);
	if (result >= 0)
		file->f_pos = pos;
	mutex_unlock(&file->f_pos_lock);
	return result;
}

/* fs/stat.c cp_new_stat for the two 64-bit ABIs. */
static long runtime_stat(const struct path *path, u32 nr, const unsigned long *args)
{
	struct kstat st;
	struct stat out;
	unsigned int arg = nr == __NR_newfstatat ? 2 : 1;
	int err;

	err = vfs_getattr(path, &st, STATX_BASIC_STATS, 0);
	if (err)
		return err;
	memset(&out, 0, sizeof(out));
	out.st_dev = new_encode_dev(st.dev);
	out.st_ino = st.ino;
	out.st_mode = st.mode;
	out.st_nlink = st.nlink;
	out.st_uid = from_kuid_munged(current_user_ns(), st.uid);
	out.st_gid = from_kgid_munged(current_user_ns(), st.gid);
	out.st_rdev = new_encode_dev(st.rdev);
	out.st_size = st.size;
	out.st_blksize = st.blksize;
	out.st_blocks = st.blocks;
	out.st_atime = st.atime.tv_sec;
	out.st_atime_nsec = st.atime.tv_nsec;
	out.st_mtime = st.mtime.tv_sec;
	out.st_mtime_nsec = st.mtime.tv_nsec;
	out.st_ctime = st.ctime.tv_sec;
	out.st_ctime_nsec = st.ctime.tv_nsec;
	return copy_to_user((void __user *)args[arg], &out, sizeof(out)) ? -EFAULT : 0;
}

static int runtime_setfl(struct file *file, u32 flags)
{
	const u32 mask = O_APPEND | O_NONBLOCK;
	int err;

	/* Change only the supported status flags of this open description.
	 * Access mode and FMODE_WRITE remain fixed at library authorization.
	 */
	if (flags & (FASYNC | O_DIRECT | O_NOATIME))
		return -EINVAL;
	if (((READ_ONCE(file->f_flags) ^ flags) & O_APPEND) && IS_APPEND(file_inode(file)))
		return -EPERM;
	if (file->f_op->check_flags) {
		err = file->f_op->check_flags(flags);
		if (err)
			return err;
	}
	spin_lock(&file->f_lock);
	file->f_flags = (file->f_flags & ~mask) | (flags & mask);
	file->f_iocb_flags = iocb_flags(file);
	spin_unlock(&file->f_lock);
	return 0;
}

/* Read identity and CLOEXEC at one publication point. A concurrent
 * dup3 can switch the same number between a placeholder and a library.
 * The old descriptor remains visible until the replacement commits.
 */
static int published_fd_flags(struct binding *b, unsigned int fd)
{
	struct runtime_files *rt = b->runtime;
	struct files_struct *files = current->files;
	struct runtime_fd *entry;
	struct file *file;
	int result = -EBADF;

	mutex_lock(&rt->fd_lock);
	spin_lock(&files->file_lock);
	file = files_lookup_fd_locked(files, fd);
	entry = xa_load(&rt->files, fd);
	if (file && (is_placeholder(b->session, file) || (entry && entry->file == file)))
		result = test_bit(fd, files_fdtable(files)->close_on_exec) ? FD_CLOEXEC : 0;
	spin_unlock(&files->file_lock);
	mutex_unlock(&rt->fd_lock);
	return result;
}

/* Pure Host operations on a pinned runtime FD (library or delegated session)
 * run before alloc_private(). Returns true if handled locally; false if Guest
 * sync (close/dup/F_SETFD) is needed.
 */
static bool runtime_local_call(struct file *file, u32 nr, const unsigned long *args,
			       struct stream_io *io, long *result)
{
	if (file->f_op == &session_fops) {
		switch (nr) {
		case __NR_close:
		case __NR_dup:
#ifdef __NR_dup2
		case __NR_dup2:
#endif
		case __NR_dup3:
			return false;
		case __NR_fcntl:
			switch ((u32)args[1]) {
			case F_DUPFD:
			case F_DUPFD_CLOEXEC:
			case F_SETFD:
				return false;
			case F_GETFL:
				*result = READ_ONCE(file->f_flags);
				return true;
			case F_SETFL:
				*result = runtime_setfl(file, args[2]);
				return true;
			default:
				*result = -EOPNOTSUPP;
				return true;
			}
		case __NR_read:
			*result = receive(file, (char __user *)args[1], args[2], &file->f_pos);
			return true;
		case __NR_write:
			*result = respond(file, (const char __user *)args[1], args[2],
					  &file->f_pos);
			return true;
		case __NR_ioctl:
			*result = session_ioctl(file, (unsigned int)args[1], args[2]);
			return true;
		default:
			*result = -EOPNOTSUPP;
			return true;
		}
	}
	switch (nr) {
	case __NR_close:
	case __NR_dup:
#ifdef __NR_dup2
	case __NR_dup2:
#endif
	case __NR_dup3:
		return false;
	case __NR_fcntl:
		switch ((u32)args[1]) {
		case F_DUPFD:
		case F_DUPFD_CLOEXEC:
		case F_SETFD:
			return false;
		case F_GETFL:
			*result = READ_ONCE(file->f_flags);
			return true;
		case F_SETFL:
			*result = runtime_setfl(file, args[2]);
			return true;
		default:
			*result = -EOPNOTSUPP;
			return true;
		}
	case __NR_read:
	case __NR_pread64:
	case __NR_readv:
	case __NR_preadv:
	case __NR_preadv2:
		*result = runtime_read(file, nr, args, io);
		return true;
	case __NR_lseek:
		if ((u32)args[2] > SEEK_MAX) {
			*result = -EINVAL;
			return true;
		}
		mutex_lock(&file->f_pos_lock);
		*result = vfs_llseek(file, args[1], args[2]);
		mutex_unlock(&file->f_pos_lock);
		return true;
	case __NR_fstat:
		*result = runtime_stat(&file->f_path, nr, args);
		return true;
	case __NR_mmap:
		if ((args[3] & MAP_SHARED) && (args[2] & PROT_WRITE))
			*result = -EACCES;
		else
			*result = vm_mmap(file, args[0], args[1], args[2],
					  args[3] & ~(MAP_DENYWRITE | MAP_EXECUTABLE), args[5]);
		return true;
	case __NR_ftruncate:
		*result = -EINVAL;
		return true;
	case __NR_ioctl:
		*result = -ENOTTY;
		return true;
	default:
		*result = -EBADF;
		return true;
	}
}

/* Operations on a pinned runtime library FD that require Guest sync. */
static long runtime_sync_call(struct binding *b, struct runtime_fd *entry,
			      u32 nr, const unsigned long *args)
{
	struct ukn_response resp;
	int err;

	err = exchange_pull(b, UKN_SYSCALL, nr, 1, 0, &resp);
	if (err || resp.action == UKN_RETURN)
		return err ?: resp.result;
	if (is_dup_call(nr) || (nr == __NR_fcntl && (u32)args[1] != F_SETFD)) {
		if (resp.action != UKN_INSTALL_FD)
			return -EPROTO;
		return install_descriptor(b, nr, args, entry->file, entry, false, NULL);
	}
	if (resp.action != UKN_CONTINUE_REPORT)
		return -EPROTO;
	return update_fd(b, nr, args, entry->file, entry);
}

#endif
