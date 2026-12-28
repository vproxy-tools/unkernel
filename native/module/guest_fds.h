/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_FDS_H
#define UKN_GUEST_FDS_H

#define UKN_REPLACING_EMPTY xa_mk_value(1)
#define UKN_REPLACING_EXIST xa_mk_value(2)

static bool guest_fd_call(u32 nr)
{
	return read_call(nr) || write_call(nr) || is_dup_call(nr) ||
	       nr == __NR_close || nr == __NR_fstat ||
	       nr == __NR_ioctl || nr == __NR_fcntl || nr == __NR_lseek ||
	       nr == __NR_ftruncate || nr == __NR_fallocate || nr == __NR_flock ||
	       nr == __NR_fsync || nr == __NR_fdatasync;
}

/* The guest owns the real open description. Use a distinct placeholder for
 * each descriptor, so a stale close can never match a dup2 replacement.
 * Only replacement of an existing FD blocks readers; empty reservations
 * (blocking FIFO open, accept, pair) return NULL immediately.
 */
static struct file *published_file(struct binding *b, unsigned int fd, struct runtime_fd **library)
{
	struct runtime_files *rt = b->runtime;
	struct file *file;

	for (;;) {
		void *state;

		mutex_lock(&rt->fd_lock);
		state = xa_load(&rt->replacing, fd);
		if (!state)
			break;
		mutex_unlock(&rt->fd_lock);
		if (state == UKN_REPLACING_EMPTY)
			return NULL;
		if (wait_event_killable(rt->published,
					xa_load(&rt->replacing, fd) != UKN_REPLACING_EXIST))
			return NULL;
	}
	file = fget(fd);
	if (file && library) {
		struct runtime_fd *entry = xa_load(&rt->files, fd);

		if (entry && entry->file == file) {
			refcount_inc(&entry->refs);
			*library = entry;
		}
	}
	mutex_unlock(&rt->fd_lock);
	return file;
}

static struct file *guest_file(struct binding *b, unsigned int fd)
{
	struct file *file = published_file(b, fd, NULL);

	if (file && !is_placeholder(b->session, file)) {
		fput(file);
		file = NULL;
	}
	return file;
}

/* Called under fd_lock, with expected pinned by the original request. */
static bool fd_matches(struct runtime_files *rt, unsigned int fd, struct file *expected)
{
	struct file *file;
	bool matches;

	if (!expected || xa_load(&rt->replacing, fd))
		return false;
	file = fget(fd);
	matches = file == expected;
	if (file)
		fput(file);
	return matches;
}

/* Unified close / F_SETFD for both Guest placeholders (entry == NULL) and
 * registered runtime files (entry != NULL).
 */
static long update_fd(struct binding *b, u32 nr, const unsigned long *args,
		      struct file *expected, struct runtime_fd *entry)
{
	struct runtime_files *rt = b->runtime;
	struct files_struct *files = current->files;
	u32 fd = args[0];
	struct ukn_response resp;
	int err, result = -EBADF;

	lock_fd_changes(rt);
	if (fd_matches(rt, fd, expected) && (!entry || xa_load(&rt->files, fd) == entry)) {
		if (nr == __NR_close) {
			if (entry) {
				put_runtime_fd(xa_erase(&rt->files, fd));
				result = close_fd(fd);
				atomic_inc(&nr_runtime_closes);
			} else {
				result = close_fd(fd);
				if (!result)
					atomic_inc(&nr_guest_closes);
			}
		} else {
			spin_lock(&files->file_lock);
			__assign_bit(fd, files_fdtable(files)->close_on_exec, args[2] & FD_CLOEXEC);
			spin_unlock(&files->file_lock);
			result = 0;
		}
	}
	mutex_unlock(&rt->fd_lock);
	err = exchange_scalar(b, UKN_HOST_RESULT, nr, result, &resp);
	return err ?: (entry ? result : resp.result);
}

/* Called with fd_lock held. */
static void apply_fd_range(struct binding *b, u32 first, u32 last, u32 flags)
{
	struct runtime_files *rt = b->runtime;
	struct files_struct *files = current->files;
	unsigned int fd, end;
	struct fdtable *fdt;

	spin_lock(&files->file_lock);
	end = min(last, files_fdtable(files)->max_fds - 1) + 1;
	spin_unlock(&files->file_lock);
	for (fd = first; fd < end; fd++) {
		struct file *file;
		struct runtime_fd *entry;
		bool runtime;

		spin_lock(&files->file_lock);
		fdt = files_fdtable(files);
		fd = find_next_bit(fdt->open_fds, end, fd);
		file = fd < end ? files_lookup_fd_locked(files, fd) : NULL;
		entry = file ? xa_load(&rt->files, fd) : NULL;
		runtime = entry && entry->file == file;
		if (!runtime && !is_placeholder(b->session, file)) {
			spin_unlock(&files->file_lock);
			continue;
		}
		if (flags & CLOSE_RANGE_CLOEXEC)
			__set_bit(fd, fdt->close_on_exec);
		spin_unlock(&files->file_lock);
		if (!(flags & CLOSE_RANGE_CLOEXEC)) {
			/* Linux close_range ignores individual flush errors. */
			close_fd(fd);
			if (runtime) {
				put_runtime_fd(xa_erase(&rt->files, fd));
				atomic_inc(&nr_runtime_closes);
			} else {
				atomic_inc(&nr_guest_closes);
			}
		}
		cond_resched();
	}
}

static int change_fd_range(struct binding *b, u32 first, u32 last, u32 flags)
{
	struct runtime_files *rt = b->runtime;
	unsigned long index = first;
	int result = 0;

	lock_fd_changes(rt);
	if ((flags & CLOSE_RANGE_UNSHARE) &&
	    (refcount_read(&rt->refs) != 1 || atomic_read(&current->files->count) != 1))
		result = -EOPNOTSUPP;
	else if (xa_find(&rt->replacing, &index, last, XA_PRESENT))
		result = -EBUSY;
	else
		apply_fd_range(b, first, last, flags);
	mutex_unlock(&rt->fd_lock);
	return result;
}

static long guest_close_range(struct binding *b, u32 first, u32 last, u32 flags)
{
	struct ukn_response resp;
	int err, result = 0;

	if (first > last || flags & ~(CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE))
		result = -EINVAL;
	else if ((flags & CLOSE_RANGE_UNSHARE) &&
		 (refcount_read(&b->runtime->refs) != 1 ||
		  atomic_read(&current->files->count) != 1))
		result = -EOPNOTSUPP;
	err = exchange_pull(b, UKN_SYSCALL, __NR_close_range, result, 0, &resp);
	if (err)
		return err;
	if (resp.action == UKN_RETURN)
		return result ?: resp.result;
	if (result || resp.action != UKN_CONTINUE_REPORT)
		return -EPROTO;
	result = change_fd_range(b, first, last, flags);
	err = exchange_scalar(b, UKN_HOST_RESULT, __NR_close_range, result, &resp);
	return err ?: result;
}

/* copy_file_range never transfers file data through the pool. Snapshot
 * both optional loff_t arguments in order. Only a positive transfer writes
 * them back; an output fault cannot undo the copy or skip the other store.
 */
static long guest_copy_file_range(struct binding *b, struct ukn_slot *slot,
				  const unsigned long *args)
{
	struct ukn_response resp;
	struct file *in, *out;
	loff_t pos[2] = { };
	long result = 0;
	int i, err;

	in = guest_file(b, args[0]);
	out = guest_file(b, args[2]);
	if (!in || !out)
		result = -EBADF;
	for (i = 0; i < 2 && !result; i++) {
		void __user *ptr = (void __user *)args[1 + 2 * i];

		if (ptr && copy_from_user(&pos[i], ptr, sizeof(pos[i])))
			result = -EFAULT;
	}
	memcpy(slot->data, pos, sizeof(pos));
	err = exchange_pull(b, UKN_SYSCALL, __NR_copy_file_range, result, sizeof(pos), &resp);
	if (err) {
		result = err;
	} else if (resp.action != UKN_RETURN || (result < 0 && resp.result >= 0) ||
		   (resp.result > 0 && resp.result > args[4])) {
		result = -EPROTO;
	} else if (resp.result <= 0 || (!args[1] && !args[3])) {
		result = resp.len ? -EPROTO : resp.result;
	} else if (resp.len != sizeof(pos) || resp.arg != 1) {
		result = -EPROTO;
	} else {
		memcpy(pos, slot->data, sizeof(pos));
		result = resp.result;
		for (i = 0; i < 2; i++) {
			void __user *ptr = (void __user *)args[1 + 2 * i];

			if (ptr && copy_to_user(ptr, &pos[i], sizeof(pos[i])))
				result = -EFAULT;
		}
	}
	if (in)
		fput(in);
	if (out)
		fput(out);
	return result;
}

/* Both endpoints must be published guest descriptors. Only offsets cross
 * the pool. The guest performs the transfer, including all pipe and socket
 * waits, and returns any partial progress before acknowledging cancellation.
 */
static long guest_transfer(struct binding *b, u32 nr, unsigned int input,
			   unsigned int output, size_t count, int faults, u32 input_len,
			   struct ukn_response *resp)
{
	struct file *in = guest_file(b, input);
	struct file *out = guest_file(b, output);
	int err = -EBADF;

	if (in && out)
		err = exchange_pull(b, UKN_SYSCALL, nr, faults, input_len, resp);
	if (in)
		fput(in);
	if (out)
		fput(out);
	if (err)
		return err;
	if (resp->action != UKN_RETURN || (faults && resp->result >= 0) ||
	    (resp->result > 0 && resp->result > count))
		return -EPROTO;
	if (resp->result == -EPIPE)
		send_sig(SIGPIPE, current, 0);
	return resp->result;
}

static long guest_sendfile(struct binding *b, struct ukn_slot *slot,
			   const unsigned long *args)
{
	loff_t __user *offset = (loff_t __user *)args[2];
	struct ukn_response resp = { };
	loff_t pos = 0;
	long result;

	if (offset && get_user(pos, offset))
		return -EFAULT;
	memcpy(slot->data, &pos, sizeof(pos));
	result = guest_transfer(b, __NR_sendfile, args[1], args[0], args[3], 0,
				sizeof(pos), &resp);
	if (!offset)
		return resp.len ? -EPROTO : result;
	/* Linux sendfile64 writes back even on error. Keep the original
	 * position if the call failed before reaching the guest VFS.
	 */
	if (resp.len) {
		if (resp.len != sizeof(pos) || resp.arg != 2)
			return -EPROTO;
		memcpy(&pos, slot->data, sizeof(pos));
	} else if (result >= 0) {
		return -EPROTO;
	}
	return put_user(pos, offset) ? -EFAULT : result;
}

static long guest_splice(struct binding *b, struct ukn_slot *slot,
			 const unsigned long *args)
{
	loff_t __user *input = (loff_t __user *)args[1];
	loff_t __user *output = (loff_t __user *)args[3];
	struct ukn_response resp = { };
	loff_t pos[2] = { };
	int faults = 0;
	long result;

	if (!args[4])
		return 0;
	if ((u32)args[5] & ~SPLICE_F_ALL)
		return -EINVAL;
	/* Defer offset faults until the guest has rejected offsets on pipes
	 * with ESPIPE. Linux accesses the output offset before the input.
	 */
	if (output && get_user(pos[1], output))
		faults |= BIT(1);
	if (input && get_user(pos[0], input))
		faults |= BIT(0);
	memcpy(slot->data, pos, sizeof(pos));
	result = guest_transfer(b, __NR_splice, args[0], args[2], args[4], faults,
				sizeof(pos), &resp);
	if (result < 0 || (!input && !output))
		return resp.len ? -EPROTO : result;
	if (resp.len != sizeof(pos) || resp.arg != 1)
		return -EPROTO;
	memcpy(pos, slot->data, sizeof(pos));
	if ((output && put_user(pos[1], output)) || (input && put_user(pos[0], input)))
		return -EFAULT;
	return result;
}

/* Neither target exports alloc_fd(start, end, flags). Temporarily reserve
 * lower holes using get_unused_fd_flags, then drop them before any RPC.
 * A reserved but not yet installed number never has an accessible file.
 */
static int reserve_guest_fd(unsigned int first, bool exact, bool cloexec)
{
	unsigned int *holes = NULL, count = 0;
	unsigned int flags = cloexec ? O_CLOEXEC : 0;
	int fd;

	if (first >= rlimit(RLIMIT_NOFILE))
		return exact ? -EBADF : -EINVAL;
	if (first) {
		holes = kvmalloc_array(first, sizeof(*holes), GFP_KERNEL);
		if (!holes)
			return -ENOMEM;
	}
	for (;;) {
		fd = get_unused_fd_flags(flags);
		if (fd < 0 || fd >= first)
			break;
		holes[count++] = fd;
		if (fatal_signal_pending(current)) {
			fd = -EINTR;
			break;
		}
		cond_resched();
	}
	while (count)
		put_unused_fd(holes[--count]);
	kvfree(holes);
	if (exact && fd >= 0 && fd != first) {
		put_unused_fd(fd);
		return -EBUSY;
	}
	return fd;
}

struct guest_install {
	unsigned int fd;
	bool cloexec;
	struct file *file, *previous;
	struct runtime_fd *library;
};

/* dup2 over an open slot keeps its open_fds and full_fds_bits unchanged.
 * Publish both the pointer and the close-on-exec bit under file_lock, as
 * in fs/file.c do_dup2(). Recheck the old identity before replacing it.
 */
static int commit_guest_fd(struct runtime_files *rt, struct guest_install *op)
{
	struct files_struct *files = current->files;
	struct runtime_fd *old = NULL;
	struct fdtable *fdt;

	if (op->previous) {
		spin_lock(&files->file_lock);
		if (files_lookup_fd_locked(files, op->fd) != op->previous) {
			spin_unlock(&files->file_lock);
			return -EBUSY;
		}
	}
	/* xa_reserve ran before the RPC. All readers take fd_lock and a
	 * replacing entry prevents other writers from changing this slot.
	 */
	if (op->library) {
		old = xa_store(&rt->files, op->fd, op->library, GFP_NOWAIT);
		if (xa_is_err(old)) {
			if (op->previous)
				spin_unlock(&files->file_lock);
			return xa_err(old);
		}
	} else if (op->previous) {
		old = xa_erase(&rt->files, op->fd);
	}
	if (!op->previous) {
		fd_install(op->fd, op->file);
	} else {
		fdt = files_fdtable(files);
		rcu_assign_pointer(fdt->fd[op->fd], op->file);
		__assign_bit(op->fd, fdt->close_on_exec, op->cloexec);
		spin_unlock(&files->file_lock);
		filp_close(op->previous, files);
		if (old) {
			put_runtime_fd(old);
			atomic_inc(&nr_runtime_closes);
		} else {
			atomic_inc(&nr_guest_closes);
		}
	}
	if (op->library)
		atomic_inc(&nr_runtime_opens);
	else
		atomic_inc(&nr_guest_installs);
	return 0;
}

/* fd_lock is held from number selection through registration. Reserved
 * numbers remain invisible to fget until the guest confirms installation.
 */
static int reserve_install(struct binding *b, struct guest_install *op,
			   unsigned int first, bool exact, struct file *library)
{
	struct runtime_files *rt = b->runtime;
	void *marker = op->previous ? UKN_REPLACING_EXIST : UKN_REPLACING_EMPTY;
	int fd, err;

	if (library) {
		op->library = kmalloc(sizeof(*op->library), GFP_KERNEL);
		if (!op->library)
			return -ENOMEM;
		refcount_set(&op->library->refs, 1);
		op->library->file = get_file(library);
		op->file = get_file(library);
	} else {
		op->file = new_placeholder(b->session);
		if (IS_ERR(op->file))
			return PTR_ERR(op->file);
	}
	fd = op->previous ? (int)first : reserve_guest_fd(first, exact, op->cloexec);
	if (fd < 0)
		goto drop_file;
	op->fd = fd;
	err = xa_insert(&rt->replacing, fd, marker, GFP_KERNEL);
	if (!err && op->library) {
		err = xa_reserve(&rt->files, fd, GFP_KERNEL);
		if (err)
			xa_erase(&rt->replacing, fd);
	}
	if (!err)
		return fd;
	if (!op->previous)
		put_unused_fd(fd);
	fd = err;
drop_file:
	fput(op->file);
	put_runtime_fd(op->library);
	op->file = NULL;
	op->library = NULL;
	return fd;
}

static int prepare_guest_fd(struct binding *b, u32 nr, const unsigned long *args,
			    struct file *source, struct runtime_fd *entry,
			    struct guest_install *op)
{
	struct runtime_files *rt = b->runtime;
	bool exact = false;
	unsigned int first = 0;

	if (nr == __NR_socket || is_accept_call(nr) || is_epoll_create(nr) ||
	    is_eventfd_call(nr) || nr == __NR_pidfd_open || nr == __NR_memfd_create ||
	    nr == __NR_bpf ||
	    nr == __NR_ioctl) {
		if ((is_accept_call(nr) || nr == __NR_ioctl) &&
		    !fd_matches(rt, args[0], source))
			return -EBADF;
	} else if (!is_open_call(nr)) {
		if (!fd_matches(rt, args[0], source) ||
		    xa_load(&rt->files, (u32)args[0]) != entry)
			return -EBADF;
		if (nr == __NR_fcntl) {
			if ((u32)args[1] != F_DUPFD && (u32)args[1] != F_DUPFD_CLOEXEC)
				return -EINVAL;
			first = args[2];
			op->cloexec = (u32)args[1] == F_DUPFD_CLOEXEC;
		} else if (nr != __NR_dup) {
			first = args[1];
			exact = true;
			if (nr == __NR_dup3) {
				if ((u32)args[2] & ~O_CLOEXEC || first == (u32)args[0])
					return -EINVAL;
				op->cloexec = !!(args[2] & O_CLOEXEC);
			} else if (first == (u32)args[0]) {
				return first; /* dup2(fd, fd) preserves FD_CLOEXEC */
			}
		}
	}
	if (exact) {
		if (first >= rlimit(RLIMIT_NOFILE))
			return -EBADF;
		if (xa_load(&rt->replacing, first))
			return -EBUSY;
		op->previous = fget(first);
		if (op->previous && !is_placeholder(b->session, op->previous)) {
			struct runtime_fd *old = xa_load(&rt->files, first);

			if (!old || old->file != op->previous)
				return -EOPNOTSUPP;
		}
	}
	return reserve_install(b, op, first, exact, entry ? entry->file : NULL);
}

/* Called with rt->fd_lock held. Shared by single and pair installs. */
static int finish_install_locked(struct runtime_files *rt, struct guest_install *op, bool commit)
{
	int err = 0;

	if (commit)
		err = commit_guest_fd(rt, op);
	if (!commit || err) {
		if (op->library) {
			xa_release(&rt->files, op->fd);
			put_runtime_fd(op->library);
		}
		if (!op->previous)
			put_unused_fd(op->fd);
		fput(op->file);
	}
	xa_erase(&rt->replacing, op->fd);
	return err;
}

static int finish_install(struct runtime_files *rt, struct guest_install *op, bool commit)
{
	int err;

	lock_fd_changes(rt);
	err = finish_install_locked(rt, op, commit);
	mutex_unlock(&rt->fd_lock);
	if (op->previous)
		wake_up_all(&rt->published);
	return err;
}

static long install_descriptor(struct binding *b, u32 nr, const unsigned long *args,
			       struct file *source, struct runtime_fd *entry,
			       bool cloexec, struct file *library_file)
{
	struct runtime_files *rt = b->runtime;
	struct guest_install op = { .cloexec = cloexec };
	struct ukn_response resp;
	int fd, err;

	lock_fd_changes(rt);
	if (library_file)
		fd = reserve_install(b, &op, 0, false, library_file);
	else
		fd = prepare_guest_fd(b, nr, args, source, entry, &op);
	mutex_unlock(&rt->fd_lock);
	err = exchange_scalar(b, UKN_HOST_RESULT, nr, fd, &resp);
	if (!err && fd >= 0 && is_accept_call(nr)) {
		/* Both sides still own reservations. A failed address store
		 * rolls back the accepted file before either FD is published.
		 * No FD mutex is held across the copy or a nested page fault.
		 */
		if (resp.action == UKN_COPY_ADDR) {
			struct ukn_slot *slot = b->data;
			int status = args[1] ? write_socket_address(slot, args[1], args[2]) :
					     -EPROTO;

			err = exchange_scalar(b, UKN_COPIED, nr, status, &resp);
			if (!err && resp.result >= 0 && resp.result != fd)
				err = -EPROTO;
		} else if (args[1] && resp.result >= 0) {
			err = -EPROTO;
		}
	}
	if (fd >= 0 && op.file) {
		int status = finish_install(rt, &op, !err && resp.result >= 0);

		if (!err)
			err = status;
	}
	if (op.previous)
		fput(op.previous);
	return err ?: (fd < 0 ? fd : resp.result);
}
#endif
