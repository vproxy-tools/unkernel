/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_EXEC_H
#define UKN_GUEST_EXEC_H

/* Use the kernel's declared prototype. On x86 the kernel may have sealed
 * this direct-only entry. Let Linux generate a direct call at our module
 * site. Never modify the target or call a sealed entry indirectly.
 */
#ifdef CONFIG_HAVE_STATIC_CALL_INLINE
DEFINE_STATIC_CALL_NULL(ukn_exec, kernel_execve);
DEFINE_STATIC_CALL_NULL(ukn_set_fs_root, set_fs_root);
DEFINE_STATIC_CALL_NULL(ukn_set_fs_pwd, set_fs_pwd);
#define run_exec static_call(ukn_exec)
#define run_set_fs_root static_call(ukn_set_fs_root)
#define run_set_fs_pwd static_call(ukn_set_fs_pwd)
#else
static typeof(&kernel_execve) run_exec __ro_after_init;
static typeof(&set_fs_root) run_set_fs_root __ro_after_init;
static typeof(&set_fs_pwd) run_set_fs_pwd __ro_after_init;
#endif

static native_wrapper host_execveat __ro_after_init;
static bool exec_available __ro_after_init;
static bool rootfs_available __ro_after_init;
static struct file *builtin_waiter;

static struct file * __init setup_waiter_shmem(size_t size)
{
#ifdef EMPTY_VMA_FLAGS
	if (__same_type(typeof(&shmem_file_setup),
			struct file *(*)(const char *, loff_t, unsigned long))) {
		struct file *(*fn)(const char *, loff_t, unsigned long) =
			(void *)shmem_file_setup;
		return fn("uk-wait", size, 0);
	} else {
		struct file *(*fn)(const char *, loff_t, vma_flags_t) =
			(void *)shmem_file_setup;
		return fn("uk-wait", size, EMPTY_VMA_FLAGS);
	}
#else
	return shmem_file_setup("uk-wait", size, 0);
#endif
}

static int __init init_builtin_waiter(void)
{
#ifdef CONFIG_X86_64
	static const u8 code[] = {
		0x89, 0xc7, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b,
	};
#else
	static const u32 code[] = { 0xd2800bc8, 0xd4000001, 0xd4200000 };
#endif
	struct {
		Elf64_Ehdr elf;
		Elf64_Phdr load, stack;
		u8 text[sizeof(code)];
	} img;
	const unsigned long base = 0x400000;
	const size_t hdr_size = sizeof(img.elf) + 2 * sizeof(img.load);
	const size_t size = hdr_size + sizeof(code);
	struct file *file, *ro;
	loff_t pos = 0;
	ssize_t wrote;
	int err;

	memset(&img, 0, sizeof(img));
	img.elf.e_ident[EI_MAG0] = ELFMAG0;
	img.elf.e_ident[EI_MAG1] = ELFMAG1;
	img.elf.e_ident[EI_MAG2] = ELFMAG2;
	img.elf.e_ident[EI_MAG3] = ELFMAG3;
	img.elf.e_ident[EI_CLASS] = ELFCLASS64;
	img.elf.e_ident[EI_DATA] = ELFDATA2LSB;
	img.elf.e_ident[EI_VERSION] = EV_CURRENT;
	img.elf.e_type = ET_EXEC;
	img.elf.e_machine = IS_ENABLED(CONFIG_X86_64) ? EM_X86_64 : EM_AARCH64;
	img.elf.e_version = EV_CURRENT;
	img.elf.e_entry = base + hdr_size;
	img.elf.e_phoff = sizeof(img.elf);
	img.elf.e_ehsize = sizeof(img.elf);
	img.elf.e_phentsize = sizeof(img.load);
	img.elf.e_phnum = 2;

	img.load.p_type = PT_LOAD;
	img.load.p_flags = PF_R | PF_X;
	img.load.p_offset = 0;
	img.load.p_vaddr = base;
	img.load.p_paddr = base;
	img.load.p_filesz = size;
	img.load.p_memsz = size;
	img.load.p_align = IS_ENABLED(CONFIG_X86_64) ? 4096 : 65536;

	img.stack.p_type = PT_GNU_STACK;
	img.stack.p_flags = PF_R | PF_W;
	memcpy(img.text, code, sizeof(code));

	file = setup_waiter_shmem(size);
	if (IS_ERR(file))
		return PTR_ERR(file);
	wrote = kernel_write(file, &img, size, &pos);
	if (wrote != size) {
		fput(file);
		return wrote < 0 ? (int)wrote : -EIO;
	}
	file_inode(file)->i_mode = S_IFREG | 0555;
	ro = dentry_open(&file->f_path, O_RDONLY, current_cred());
	fput(file);
	if (IS_ERR(ro))
		return PTR_ERR(ro);
	err = ukn_check_image(ro, false);
	if (err) {
		fput(ro);
		return err;
	}
	builtin_waiter = ro;
	return 0;
}

static void exit_builtin_waiter(void)
{
	if (builtin_waiter) {
		fput(builtin_waiter);
		builtin_waiter = NULL;
	}
}

static int __init init_host_exec(void)
{
	unsigned long addr, root_addr, pwd_addr;
	int err = find_entry("kernel_execve", &addr, IS_ENABLED(CONFIG_HAVE_STATIC_CALL_INLINE));

	if (err)
		return err;
#ifdef CONFIG_HAVE_STATIC_CALL_INLINE
	static_call_update(ukn_exec, (typeof(&kernel_execve))addr);
#else
	run_exec = (typeof(&kernel_execve))addr;
#endif
	err = init_builtin_waiter();
	if (err)
		return err;
	exec_available = true;
	if (!find_entry("set_fs_root", &root_addr, IS_ENABLED(CONFIG_HAVE_STATIC_CALL_INLINE)) &&
	    !find_entry("set_fs_pwd", &pwd_addr, IS_ENABLED(CONFIG_HAVE_STATIC_CALL_INLINE)) &&
	    !find_wrapper(WRAPPER "sys_execveat", &host_execveat)) {
#ifdef CONFIG_HAVE_STATIC_CALL_INLINE
		static_call_update(ukn_set_fs_root, (typeof(&set_fs_root))root_addr);
		static_call_update(ukn_set_fs_pwd, (typeof(&set_fs_pwd))pwd_addr);
#else
		run_set_fs_root = (typeof(&set_fs_root))root_addr;
		run_set_fs_pwd = (typeof(&set_fs_pwd))pwd_addr;
#endif
		rootfs_available = true;
	}
	return 0;
}

static int apply_session_rootfs(struct session *s)
{
	int err;

	if (!s->has_rootfs)
		return 0;
	if (!rootfs_available)
		return -EOPNOTSUPP;
	if (current->fs->users > 1) {
		err = unshare_fs_struct();
		if (err)
			return err;
	}
	run_set_fs_root(current->fs, &s->rootfs_path);
	run_set_fs_pwd(current->fs, &s->rootfs_path);
	return 0;
}

static void restore_owner_rootfs(struct ukn_root *root)
{
	if (!rootfs_available || !root || !root->has_owner_root)
		return;
	if (current->fs->users > 1 && unshare_fs_struct())
		return;
	run_set_fs_root(current->fs, &root->owner_root);
	run_set_fs_pwd(current->fs, &root->owner_root);
}

/* The owner supplies the final argument list after interpreter rewriting.
 * Keep both vectors and all strings together, with no retained user pointer.
 */
struct staged_exec {
	struct file *file;
	u32 argc;
	const char *argv[];
};

static void free_stage(struct staged_exec *stage)
{
	if (stage) {
		if (stage->file)
			fput(stage->file);
		kvfree(stage);
	}
}

/* Resolve an executable FD supplied by the current task (which may itself be
 * a nested Unkernel bound in an outer session).
 * - Base case (root Host U0, lookup(current) == NULL): return the real Host file.
 * - Inductive step (nested Uk): the FD must be a Guest placeholder of Uk's
 *   parent session; ask the parent session via UKN_RESOLVE_EXEC to validate
 *   its :rx export and supply its own FD via UKN_PROVIDE_EXEC, recursively
 *   climbing to U0 with O(1) kernel stack per process.
 */
static int resolve_exec_file(int fd, struct file **out)
{
	struct binding *caller_b;
	struct ukn_response resp;
	struct file *f, *resolved;
	int err;

	if (fd < 0)
		return -EBADF;
	rcu_read_lock();
	caller_b = lookup(current);
	rcu_read_unlock();
	if (!caller_b) {
		f = fget(fd);
		if (!f)
			return -EBADF;
		*out = f;
		return 0;
	}
	f = published_file(caller_b, (unsigned int)fd, NULL);
	if (!f)
		return -EBADF;
	if (!is_placeholder(caller_b->session, f)) {
		fput(f);
		return -EACCES;
	}
	fput(f);
	err = exchange_scalar(caller_b, UKN_RESOLVE_EXEC, (u32)fd, 0, &resp);
	caller_b->call_id = 0;
	spin_lock(&caller_b->session->lock);
	resolved = caller_b->resolved_exec;
	caller_b->resolved_exec = NULL;
	spin_unlock(&caller_b->session->lock);
	if (err) {
		if (resolved)
			fput(resolved);
		return err;
	}
	if (resp.result < 0) {
		if (resolved)
			fput(resolved);
		return (int)resp.result;
	}
	if (!resolved)
		return -EIO;
	*out = resolved;
	return 0;
}

static int provide_exec(struct session *s, const struct ukn_provide_exec __user *arg)
{
	struct ukn_provide_exec prov;
	struct file *resolved = NULL;
	struct binding *b;
	long result;
	int err;

	if (copy_from_user(&prov, arg, sizeof(prov)))
		return -EFAULT;
	if (!prov.id || !prov.task || !prov.generation || prov.reserved ||
	    prov.slot >= s->task_limit)
		return -EINVAL;
	if (prov.fd < 0) {
		result = prov.fd >= -MAX_ERRNO ? prov.fd : -EACCES;
	} else {
		err = resolve_exec_file(prov.fd, &resolved);
		result = err < 0 ? err : 0;
	}
	spin_lock(&s->lock);
	if (s->stopped) {
		err = -ESHUTDOWN;
	} else {
		b = bound_slot(s, prov.slot);
		if (!b || b->state != BIND_ACTIVE || b->req_state != UKN_REQ_AWAITING ||
		    b->generation != prov.generation || b->task != prov.task ||
		    b->request.req.id != prov.id ||
		    b->request.req.type != UKN_RESOLVE_EXEC) {
			err = -ENOENT;
		} else {
			if (b->resolved_exec)
				fput(b->resolved_exec);
			b->resolved_exec = resolved;
			resolved = NULL;
			finish_pending(b);
			withdraw(s, &b->cancel, false);
			b->answer = (struct ukn_response) {
				.id = prov.id,
				.result = result,
				.action = UKN_RETURN,
			};
			WRITE_ONCE(b->req_state, UKN_REQ_ANSWERED);
			wake_up_all(&b->replied);
			err = 0;
		}
	}
	spin_unlock(&s->lock);
	if (resolved)
		fput(resolved);
	return err;
}

static int set_rootfs_ioctl(struct session *s, const struct ukn_rootfs __user *uarg)
{
	struct ukn_rootfs r;
	struct file *dir = NULL;
	int err;

	if (!rootfs_available)
		return -EOPNOTSUPP;
	if (copy_from_user(&r, uarg, sizeof(r)))
		return -EFAULT;
	if (r.dir_fd < 0 || (r.flags & ~(UKN_ROOTFS_F_NATIVE_ONLY | UKN_ROOTFS_F_RDONLY)))
		return -EINVAL;
	err = resolve_exec_file(r.dir_fd, &dir);
	if (err)
		return err;
	if (!S_ISDIR(file_inode(dir)->i_mode)) {
		fput(dir);
		return -ENOTDIR;
	}
	spin_lock(&s->lock);
	if (s->stopped) {
		err = -ESHUTDOWN;
	} else if (s->has_rootfs) {
		err = -EBUSY;
	} else {
		s->rootfs_path = dir->f_path;
		path_get(&s->rootfs_path);
		s->has_rootfs = true;
		s->native_only = !!(r.flags & UKN_ROOTFS_F_NATIVE_ONLY);
		s->rootfs_ro = !!(r.flags & UKN_ROOTFS_F_RDONLY);
		err = 0;
	}
	spin_unlock(&s->lock);
	fput(dir);
	return err;
}

static bool is_staged_memfd_handle(u32 h)
{
	return h >= UKN_MEMFD_HANDLE_BASE &&
	       h < UKN_MEMFD_HANDLE_BASE + UKN_MEMFD_MAX_SLOTS;
}

static int take_staged_memfd(struct session *s, u32 h, struct file **out)
{
	struct file *f;

	if (!is_staged_memfd_handle(h))
		return -EBADF;
	f = xa_erase(&s->staged_memfds, h - UKN_MEMFD_HANDLE_BASE);
	if (!f)
		return -ENOENT;
	*out = f;
	return 0;
}

static int stage_exec(struct session *s, const struct ukn_stage_exec __user *arg)
{
	struct ukn_stage_exec input;
	struct staged_exec *stage;
	struct binding *b;
	unsigned int i, n;
	char *p, *end;
	int err = -EINVAL;

	if (copy_from_user(&input, arg, sizeof(input)))
		return -EFAULT;
	if (!input.id || !input.task || !input.argc || !input.generation ||
	    input.slot >= s->task_limit || input.bytes > UKN_ARG_MAX ||
	    (u64)input.argc + input.envc > min_t(u32, input.bytes, UKN_ARG_MAX / sizeof(char *)))
		return -EINVAL;
	n = input.argc + input.envc;
	stage = kvmalloc(struct_size(stage, argv, n + 2) + input.bytes, GFP_KERNEL);
	if (!stage)
		return -ENOMEM;
	stage->file = NULL;
	if (is_staged_memfd_handle(input.fd))
		err = take_staged_memfd(s, input.fd, &stage->file);
	else
		err = resolve_exec_file((int)input.fd, &stage->file);
	if (err)
		goto out;
	err = -EINVAL;
	stage->argc = input.argc;
	stage->argv[input.argc] = NULL;
	stage->argv[n + 1] = NULL;
	p = (char *)&stage->argv[n + 2];
	end = p + input.bytes;
	if (copy_from_user(p, u64_to_user_ptr(input.strings), input.bytes)) {
		err = -EFAULT;
		goto out;
	}
	for (i = 0; i < n; i++) {
		char *nul = memchr(p, 0, end - p);

		if (!nul)
			goto out;
		if (nul - p >= MAX_ARG_STRLEN) {
			err = -E2BIG;
			goto out;
		}
		stage->argv[i + (i >= input.argc)] = p;
		p = nul + 1;
	}
	if (p != end)
		goto out;

	/* A reply, fatal signal or teardown may race the copies above. Look up
	 * the target slot directly and transfer ownership only to a live exec
	 * awaiting its final input chunk.
	 */
	spin_lock(&s->lock);
	if (s->stopped) {
		err = -ESHUTDOWN;
	} else {
		b = bound_slot(s, input.slot);
		if (!b || b->state != BIND_ACTIVE || b->req_state != UKN_REQ_AWAITING ||
		    b->transferring || b->generation != input.generation ||
		    b->task != input.task || b->request.req.id != input.id ||
		    !((exec_call(b->request.req.nr) && b->exec_total &&
		       b->exec_sent == b->exec_total) ||
		      (b->emu_waiter && b->request.req.type == UKN_EMU_WAIT))) {
			err = -ENOENT;
		} else if (b->stage) {
			err = -EALREADY;
		} else {
			b->stage = stage;
			stage = NULL;
			err = 0;
		}
	}
	spin_unlock(&s->lock);
out:
	free_stage(stage);
	return err;
}

static int grow_exec_input(struct ukn_exec_input **inp, size_t *cap, size_t need)
{
	const size_t max_cap = sizeof(**inp) + PATH_MAX + UKN_ARG_MAX;
	size_t next = *cap;
	struct ukn_exec_input *grown;

	if (need <= next)
		return 0;
	if (need > max_cap)
		return -E2BIG;
	while (next < need)
		next = min(max_cap, next * 2);
	grown = kvmalloc(next, GFP_KERNEL);
	if (!grown)
		return -ENOMEM;
	memcpy(grown, *inp, *cap);
	kvfree(*inp);
	*inp = grown;
	*cap = next;
	return 0;
}

static int exec_strings(struct ukn_exec_input **inp, size_t *cap,
			unsigned long address, bool is_env)
{
	const char __user *const __user *vec = (void __user *)address;
	const char __user *str;

	if (!vec)
		return 0;
	for (;;) {
		struct ukn_exec_input *in = *inp;
		u32 idx = is_env ? in->envc : in->argc;
		size_t limit = min_t(size_t, MAX_ARG_STRLEN, UKN_ARG_MAX - in->bytes);
		size_t used = sizeof(*in) + in->path_bytes + in->bytes;

		if (get_user(str, vec + idx))
			return -EFAULT;
		if (!str)
			return 0;
		if (!limit || in->argc + in->envc >= UKN_ARG_MAX / sizeof(char *))
			return -E2BIG;
		for (;;) {
			char *strings;
			size_t avail;
			long len;

			if (*cap <= used) {
				int err = grow_exec_input(inp, cap, used + 1);

				if (err)
					return err;
			}
			in = *inp;
			strings = (char *)(in + 1) + in->path_bytes;
			avail = min_t(size_t, limit, *cap - used);
			len = strncpy_from_user(strings + in->bytes, str, avail);
			if (len < 0)
				return len;
			if ((size_t)len < avail) {
				in->bytes += len + 1;
				if (is_env)
					in->envc++;
				else
					in->argc++;
				break;
			}
			if (avail == limit)
				return -E2BIG;
			len = grow_exec_input(inp, cap, used + avail + 1);
			if (len)
				return len;
		}
	}
}

static bool single_private_leader(struct binding *b)
{
	return thread_group_leader(current) && thread_group_empty(current) &&
	       refcount_read(&b->runtime->refs) == 1 &&
	       atomic_read(&current->files->count) == 1;
}

/* pthread_join() returns as soon as clear_child_tid fires in mm_release(),
 * before the exiting sibling finishes exit_files(), on_exit() and release_task().
 * Wait briefly only when every sibling is already PF_EXITING; live siblings
 * fail immediately with EOPNOTSUPP.
 */
static bool wait_exiting_siblings(struct binding *b)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(200);

	if (!thread_group_leader(current))
		return false;
	for (;;) {
		struct task_struct *t;
		bool all_exiting = true;

		if (single_private_leader(b))
			return true;
		rcu_read_lock();
		for_each_thread(current, t) {
			if (t != current && !(READ_ONCE(t->flags) & PF_EXITING)) {
				all_exiting = false;
				break;
			}
		}
		rcu_read_unlock();
		if (!all_exiting || time_after(jiffies, deadline) || fatal_signal_pending(current))
			return false;
		usleep_range(50, 200);
	}
}

static int snapshot_exec(struct binding *b, struct ukn_exec_input **inp,
			 size_t *cap, u32 nr, const unsigned long *args)
{
	int at = nr == __NR_execveat;
	struct ukn_exec_input *in = *inp;
	char *name = (char *)(in + 1);
	unsigned long flags;
	int err, len, sig;

	if (!exec_available || !task_no_new_privs(current) || !wait_exiting_siblings(b))
		return -EOPNOTSUPP;
	*in = (struct ukn_exec_input) {
		.dirfd = at ? (int)args[0] : AT_FDCWD,
		.flags = at ? (u32)args[4] : 0,
	};
	if (in->flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW))
		return -EINVAL;
	len = copy_bounded_path(name, PATH_MAX, args[at]);
	if (len < 0)
		return len;
	if (len == 1 && !(in->flags & AT_EMPTY_PATH))
		return -ENOENT;
	if (*name != '/' && in->dirfd != AT_FDCWD) {
		struct file *file = guest_file(b, in->dirfd);

		if (!file)
			return -EBADF;
		fput(file);
	}
	in->path_bytes = len;
	err = exec_strings(inp, cap, args[at + 1], false);
	if (!err)
		err = exec_strings(inp, cap, args[at + 2], true);
	if (err)
		return err;

	in = *inp;
	/* Both LP64 ABIs use bit (signal - 1). Exec preserves the calling
	 * thread's mask and explicit SIG_IGN dispositions, resetting caught
	 * handlers even for signals whose default action is to ignore them.
	 */
	BUILD_BUG_ON(_NSIG != 64 || sizeof(current->blocked) != sizeof(in->blocked));
	spin_lock_irqsave(&current->sighand->siglock, flags);
	in->blocked = current->blocked.sig[0];
	for (sig = 0; sig < _NSIG; sig++)
		if (current->sighand->action[sig].sa.sa_handler == SIG_IGN)
			in->ignored |= BIT_ULL(sig);
	spin_unlock_irqrestore(&current->sighand->siglock, flags);
	return sizeof(*in) + in->path_bytes + in->bytes;
}

/* kernel_execve takes a kernel pathname. Require both an actual procfs FD
 * link and the exact mounted path of our pinned descriptor. The single
 * caller owns this FD table throughout the lookup and the exec.
 */
static int verify_exec_path(const char *name, struct file *image)
{
	struct path path;
	int err = kern_path(name, 0, &path);

	if (err)
		return err;
	if (path.dentry->d_sb->s_magic != PROC_SUPER_MAGIC || !d_is_symlink(path.dentry))
		err = -EACCES;
	path_put(&path);
	if (err)
		return err;
	err = kern_path(name, LOOKUP_FOLLOW, &path);
	if (!err) {
		if (!path_equal(&path, &image->f_path))
			err = -EACCES;
		path_put(&path);
	}
	return err;
}

static unsigned int guest_cloexec_count(struct binding *b)
{
	struct files_struct *files = current->files;
	struct fdtable *fdt;
	unsigned int fd, count = 0;

	/* The task owns a private table. No other task can mutate it. */
	rcu_read_lock();
	fdt = files_fdtable(files);
	for_each_set_bit(fd, fdt->close_on_exec, fdt->max_fds) {
		if (is_placeholder(b->session, rcu_dereference(fdt->fd[fd])))
			count++;
	}
	rcu_read_unlock();
	return count;
}

static void prune_exec_files(struct runtime_files *rt)
{
	struct runtime_fd *entry;
	unsigned long fd;

	xa_for_each(&rt->files, fd, entry) {
		struct file *file = fget(fd);

		if (!file) {
			put_runtime_fd(xa_erase(&rt->files, fd));
			atomic_inc(&nr_runtime_closes);
		} else {
			if (file != entry->file)
				send_sig(SIGKILL, current, 1);
			fput(file);
		}
	}
}

/* Execute an open FD directly via sys_execveat(AT_EMPTY_PATH) without relying
 * on Host /proc (which is invisible once current->fs->root is confined to the
 * session's Native-Only rootfs). Stages argv/envp in a temporary anonymous VMA
 * inside the outgoing mm; Linux frees it automatically on exec success.
 */
static int replace_image_execveat(struct binding *b, int fd,
				  const char *const *argv, const char *const *envp)
{
	size_t argc = 0, envc = 0, str_bytes = 0, vec_bytes, total, map_len, i, pos;
	unsigned long uaddr, u_empty, u_argv, u_envp;
	unsigned long *vecs;
	struct pt_regs regs;
	char *kbuf;
	long ret;

	while (argv && argv[argc]) {
		str_bytes += strlen(argv[argc]) + 1;
		argc++;
	}
	while (envp && envp[envc]) {
		str_bytes += strlen(envp[envc]) + 1;
		envc++;
	}
	vec_bytes = (argc + 1 + envc + 1) * sizeof(unsigned long);
	total = ALIGN(1, sizeof(unsigned long)) + vec_bytes + str_bytes;
	if (total > UKN_ARG_MAX + PAGE_SIZE)
		return -E2BIG;
	map_len = PAGE_ALIGN(total);
	kbuf = kvzalloc(total, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	uaddr = vm_mmap(NULL, 0, map_len, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(uaddr)) {
		kvfree(kbuf);
		return (int)uaddr;
	}

	u_empty = uaddr;
	kbuf[0] = '\0';
	pos = ALIGN(1, sizeof(unsigned long));
	u_argv = uaddr + pos;
	vecs = (unsigned long *)(kbuf + pos);
	pos += vec_bytes;
	u_envp = u_argv + (argc + 1) * sizeof(unsigned long);

	for (i = 0; i < argc; i++) {
		size_t n = strlen(argv[i]) + 1;

		vecs[i] = uaddr + pos;
		memcpy(kbuf + pos, argv[i], n);
		pos += n;
	}
	vecs[argc] = 0;
	for (i = 0; i < envc; i++) {
		size_t n = strlen(envp[i]) + 1;

		vecs[argc + 1 + i] = uaddr + pos;
		memcpy(kbuf + pos, envp[i], n);
		pos += n;
	}
	vecs[argc + 1 + envc] = 0;

	if (copy_to_user((void __user *)uaddr, kbuf, total)) {
		kvfree(kbuf);
		vm_munmap(uaddr, map_len);
		return -EFAULT;
	}
	kvfree(kbuf);

	memset(&regs, 0, sizeof(regs));
#ifdef CONFIG_X86_64
	regs.di = (unsigned long)fd;
	regs.si = u_empty;
	regs.dx = u_argv;
	regs.r10 = u_envp;
	regs.r8 = AT_EMPTY_PATH;
#else
	regs.regs[0] = (unsigned long)fd;
	regs.regs[1] = u_empty;
	regs.regs[2] = u_argv;
	regs.regs[3] = u_envp;
	regs.regs[4] = AT_EMPTY_PATH;
#endif
	WRITE_ONCE(b->in_host_exec, true);
	ret = host_execveat(&regs);
	WRITE_ONCE(b->in_host_exec, false);
	if (ret < 0)
		vm_munmap(uaddr, map_len);
	return (int)ret;
}

static int replace_image(struct binding *b, struct file *file,
			 const char *const *argv, const char *const *envp,
			 bool allow_interp)
{
	char name[48];
	unsigned int closed;
	int fd, err;
	bool use_execveat = b->session->has_rootfs && rootfs_available;

	if (!file || (!exec_available && !use_execveat) || !task_no_new_privs(current) ||
	    !single_private_leader(b))
		return -EOPNOTSUPP;
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;
	fd_install(fd, get_file(file));
	err = ukn_pin_image_ex(&b->image, fd, allow_interp, b->session->has_rootfs);
	if (err)
		goto close;
	closed = guest_cloexec_count(b);
	b->image_matched = false;
	if (use_execveat) {
		err = replace_image_execveat(b, fd, argv, envp);
	} else {
		snprintf(name, sizeof(name), "/proc/thread-self/fd/%d", fd);
		err = verify_exec_path(name, b->image);
		if (err)
			goto unpin;
		err = run_exec(name, argv, envp);
	}
	if (!err)
		atomic_add(closed, &nr_guest_closes);
unpin:
	ukn_unpin_image(&b->image);
close:
	if (err) {
		close_fd(fd);
		return err;
	}
	prune_exec_files(b->runtime);
	if (!b->image_matched) {
		send_sig(SIGKILL, current, 1);
		return -EIO;
	}
	return 0;
}

static long wait_for_emulation(struct binding *b, u32 nr)
{
	struct ukn_response resp;
	int err, sig;

	atomic_inc(&nr_emu_waits);
	err = exchange_scalar(b, UKN_EMU_WAIT, nr, 0, &resp);
	if (err) {
		send_sig(SIGKILL, current, 1);
		return -EINTR;
	}
	if (resp.action == UKN_CONTINUE_REPORT) {
		struct staged_exec *stage;
		u32 streams = resp.arg;
		int i;

		spin_lock(&b->session->lock);
		stage = b->stage;
		b->stage = NULL;
		spin_unlock(&b->session->lock);
		if (!stage) {
			send_sig(SIGKILL, current, 1);
			return -EPROTO;
		}
		for (i = 0; i < 3; i++)
			close_fd(i);
		err = install_streams(b, streams);
		if (!err)
			err = replace_image(b, stage->file, stage->argv,
					    stage->argv + stage->argc + 1, true);
		free_stage(stage);
		if (!err) {
			mutex_lock(&b->session->signal_lock);
			spin_lock(&b->session->lock);
			b->emu_waiter = false;
			spin_unlock(&b->session->lock);
			mutex_unlock(&b->session->signal_lock);
		}
		if (exchange_scalar(b, UKN_HOST_RESULT, nr, err, &resp) || err) {
			send_sig(SIGKILL, current, 1);
			return -EINTR;
		}
		return 0;
	}
	/* The helper has no caught handlers. force_sig resets an inherited
	 * SIG_IGN disposition and unblocks the terminal signal if necessary.
	 */
	sig = resp.result & 0x7f;
	if (sig)
		force_sig(sig);
	return resp.result >> 8;
}

/* Final Host admission check for Native -> EMU handoff, synchronized with
 * signal_task() and signal_member() via s->signal_lock.
 */
static int check_emu_fds(struct binding *b)
{
	struct runtime_files *rt = b->runtime;
	struct files_struct *files = current->files;
	struct fdtable *fdt;
	unsigned int fd;
	int err = 0;

	lock_fd_changes(rt);
	if (refcount_read(&rt->refs) != 1 || atomic_read(&files->count) != 1 ||
	    !xa_empty(&rt->replacing)) {
		err = -EOPNOTSUPP;
		goto unlock;
	}
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	if (find_next_andnot_bit(fdt->open_fds, fdt->close_on_exec, fdt->max_fds, 3) < fdt->max_fds) {
		err = -EOPNOTSUPP;
	} else {
		for (fd = 0; fd < 3; fd++) {
			struct file *file = files_lookup_fd_locked(files, fd);

			if (!file || test_bit(fd, fdt->close_on_exec))
				continue;
			if (xa_load(&rt->files, fd) || !is_placeholder(b->session, file)) {
				err = -EOPNOTSUPP;
				break;
			}
		}
	}
	spin_unlock(&files->file_lock);
unlock:
	mutex_unlock(&rt->fd_lock);
	return err;
}

static long switch_to_emu(struct binding *b, u32 nr)
{
	static const char *const waiter_argv[] = { "uk-wait", NULL };
	struct session *s = b->session;
	struct binding *other;
	struct ukn_response resp;
	bool keep_pid1 = b->pidns && task_pid_vnr(current) == 1;
	bool root = (b->process_id == b->family) && !keep_pid1;
	bool has_pending;
	unsigned long flags;
	int err, result = 0;

	mutex_lock(&s->signal_lock);
	if (!single_private_leader(b)) {
		result = -EOPNOTSUPP;
		goto unlock_sig;
	}
	result = check_emu_fds(b);
	if (result)
		goto unlock_sig;
	rcu_read_lock();
	if (!list_empty(&current->children))
		result = -EOPNOTSUPP;
	rcu_read_unlock();
	if (result)
		goto unlock_sig;
	spin_lock_irqsave(&current->sighand->siglock, flags);
	has_pending = !sigisemptyset(&current->pending.signal) ||
		      !sigisemptyset(&current->signal->shared_pending.signal);
	spin_unlock_irqrestore(&current->sighand->siglock, flags);
	if (has_pending) {
		result = -EOPNOTSUPP;
		goto unlock_sig;
	}
	if (!root && (!builtin_waiter || !exec_available || !task_no_new_privs(current))) {
		result = -EOPNOTSUPP;
		goto unlock_sig;
	}
	spin_lock(&s->lock);
	if (s->stopped) {
		result = -ESHUTDOWN;
	} else {
		list_for_each_entry(other, &s->members, member) {
			if (other != b && other->state == BIND_ACTIVE && other->tgid == b->tgid) {
				result = -EOPNOTSUPP;
				break;
			}
		}
		if (!result) {
			if (root)
				b->retiring = true;
			else
				b->emu_waiter = true;
		}
	}
	spin_unlock(&s->lock);
unlock_sig:
	mutex_unlock(&s->signal_lock);
	if (result) {
		err = exchange_scalar(b, UKN_HOST_RESULT, nr, result, &resp);
		atomic_inc(&nr_reexec_failures);
		return err ?: result;
	}
	if (root) {
		/* Point of no return: tell Guest we approved the switch and
		 * wait for Guest to install EMU and return UKN_RETURN(0).
		 */
		exchange_scalar(b, UKN_HOST_RESULT, nr, 0, &resp);
		atomic_inc(&nr_reexec_emu);
		send_sig(SIGKILL, current, 1);
		return -EINTR;
	}
	result = replace_image(b, builtin_waiter, waiter_argv, waiter_argv + 1, false);
	if (!result)
		return wait_for_emulation(b, nr);
	mutex_lock(&s->signal_lock);
	spin_lock(&s->lock);
	b->emu_waiter = false;
	spin_unlock(&s->lock);
	mutex_unlock(&s->signal_lock);
	err = exchange_scalar(b, UKN_HOST_RESULT, nr, result, &resp);
	atomic_inc(&nr_reexec_failures);
	return err ?: result;
}

static long guest_exec(struct binding *b, struct ukn_slot *slot, u32 nr,
		       const unsigned long *args)
{
	struct ukn_exec_input *in;
	struct ukn_response resp;
	struct staged_exec *stage;
	long result = -ENOMEM;
	u32 type = UKN_SYSCALL, chunk;
	size_t in_cap = 16384;
	int err;

	BUILD_BUG_ON(sizeof(*in) + PATH_MAX > 16384);
	in = kvmalloc(in_cap, GFP_KERNEL);
	if (!in)
		goto done;
	result = snapshot_exec(b, &in, &in_cap, nr, args);
	b->exec_total = result > 0 ? result : 0;
	b->exec_sent = 0;
	for (;;) {
		chunk = min_t(u32, b->exec_total - b->exec_sent, UKN_DATA_SIZE);
		if (chunk)
			memcpy(slot->data, (char *)in + b->exec_sent, chunk);
		b->exec_sent += chunk;
		if (b->exec_sent == b->exec_total) {
			kvfree(in);
			in = NULL;
		}
		err = exchange_pull(b, type, nr, type == UKN_SYSCALL ? result : (long)chunk,
				    chunk, &resp);
		if (err || resp.action != UKN_EXEC_MORE)
			break;
		type = UKN_HOST_RESULT;
	}
	kvfree(in);
	spin_lock(&b->session->lock);
	stage = b->stage;
	b->stage = NULL;
	b->exec_total = 0;
	spin_unlock(&b->session->lock);
	if (err || resp.action == UKN_RETURN) {
		free_stage(stage);
		result = err ?: resp.result;
		goto done;
	}
	/* Free the 68 KiB transport frame before image replacement or EMU switch. */
	release_private(b);
	if (resp.action == UKN_SWITCH_EMU)
		return switch_to_emu(b, nr);
	result = replace_image(b, stage->file, stage->argv, stage->argv + stage->argc + 1, true);
	free_stage(stage);
	err = exchange_scalar(b, UKN_HOST_RESULT, nr, result, &resp);
	if (!result && err)
		send_sig(SIGKILL, current, 1);
	result = err ?: result;
done:
	atomic_inc(result ? &nr_reexec_failures : &nr_reexecs);
	return result;
}

#endif
