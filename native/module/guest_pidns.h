/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_PIDNS_H
#define UKN_GUEST_PIDNS_H

/*
 * Flat Level-1 Host PID namespace mapping, U0 Spawner coordination, and
 * event-driven pidns teardown (ABI v13).
 *
 * Lock ordering (strictly monotonic):
 *   bind_lock -> s->lock -> s->pidns_lock (leaf)
 *   root->spawn_lock is always acquired as a leaf lock (never while holding
 *   bind_lock, s->lock, or s->pidns_lock).
 */

static struct workqueue_struct *pidns_wq;

static atomic_t nr_active_spawns = ATOMIC_INIT(0);

static void free_pidns(struct kref *refs)
{
	struct ukn_pidns *pns = container_of(refs, struct ukn_pidns, refs);

	kref_put(&pns->session->refs, free_session);
	kfree(pns);
}

static bool root_enqueue_reap(struct ukn_root *root, struct ukn_reap_node *node)
{
	unsigned long flags;
	bool queued = false;

	spin_lock_irqsave(&root->spawn_lock, flags);
	if (!root->stopped && list_empty(&node->link)) {
		list_add_tail(&node->link, &root->reap_queue);
		wake_up(&root->spawn_wq);
		queued = true;
	}
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	return queued;
}

static void pidns_teardown_work_fn(struct work_struct *work)
{
	struct ukn_pidns *pns = container_of(work, struct ukn_pidns, teardown_work);
	struct session *s = pns->session;
	struct ukn_root *root = s->root;
	struct pid *anchor, *init_pid;
	struct file *ns_file;
	pid_t anchor_outer;

	spin_lock(&s->pidns_lock);
	anchor = pns->anchor_tgid;
	pns->anchor_tgid = NULL;
	init_pid = pns->init_tgid;
	pns->init_tgid = NULL;
	ns_file = pns->pidns_file;
	pns->pidns_file = NULL;
	pns->ns = NULL;
	anchor_outer = pns->anchor_outer_pid;
	spin_unlock(&s->pidns_lock);

	if (anchor) {
		kill_pid(anchor, SIGKILL, 1);
		put_pid(anchor);
		if (anchor_outer > 0) {
			pns->anchor_reap.outer_pid = anchor_outer;
			pns->anchor_reap.pns_id = pns->pns_id;
			pns->anchor_reap.owner_pns = pns;
			pns->anchor_reap.owner_binding = NULL;
			kref_get(&pns->refs);
			if (!root_enqueue_reap(root, &pns->anchor_reap))
				kref_put(&pns->refs, free_pidns);
		}
	}
	if (init_pid)
		put_pid(init_pid);
	if (ns_file)
		fput(ns_file);

	atomic_dec(&nr_pidns_active);
	atomic_inc(&nr_pidns_reclaimed);
	kref_put(&pns->refs, free_pidns);
}

/* Must be called with s->pidns_lock held (caller may also hold bind_lock and s->lock).
 * Synchronously erases from s->pidns_table when active_tasks reaches 0 so Guest
 * cannot observe UKN_EXIT and reuse the same inum before the old entry is gone.
 */
static void pidns_put_task_locked(struct ukn_pidns *pns)
{
	struct session *s = pns->session;

	lockdep_assert_held(&s->pidns_lock);
	if (WARN_ON_ONCE(!pns->active_tasks))
		return;
	if (--pns->active_tasks > 0)
		return;
	if (!pns->dying) {
		pns->dying = true;
		xa_erase(&s->pidns_table, pns->guest_pidns_id);
		s->pidns_count--;
		/* Transfer the table's kref to teardown_work. */
		queue_work(pidns_wq, &pns->teardown_work);
	}
}

static void pidns_put_task(struct ukn_pidns *pns)
{
	struct session *s = pns->session;

	spin_lock(&s->pidns_lock);
	pidns_put_task_locked(pns);
	spin_unlock(&s->pidns_lock);
}

static struct ukn_pidns *alloc_pidns(struct session *s, u64 guest_pidns_id)
{
	struct ukn_pidns *pns = kzalloc(sizeof(*pns), GFP_KERNEL);

	if (!pns)
		return NULL;
	kref_init(&pns->refs);
	kref_get(&s->refs);
	pns->session = s;
	pns->pns_id = atomic64_inc_return(&next_id);
	pns->guest_pidns_id = guest_pidns_id;
	INIT_WORK(&pns->teardown_work, pidns_teardown_work_fn);
	INIT_LIST_HEAD(&pns->anchor_reap.link);
	return pns;
}

static bool pidns_is_valid_target(struct ukn_root *root, struct ukn_pidns *pns)
{
	return pns && pns->ns && pns->ns->level > 0 &&
	       pns->ns != root->owner_ns &&
	       pns->ns->parent == root->owner_ns;
}

/* Call sys_setns on a kernel-owned nsfs file (never a user-supplied FD).
 * Only called by the non-BIND_ACTIVE U0 Spawner thread -> zero ftrace re-entry.
 */
static int host_setns_file(struct file *ns_file)
{
	struct cred *elevated;
	const struct cred *old;
	struct pt_regs regs;
	int fd, err;

	if (!ns_file || file_inode(ns_file)->i_sb->s_magic != NSFS_MAGIC)
		return -EINVAL;
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;
	fd_install(fd, get_file(ns_file));

	elevated = prepare_creds();
	if (!elevated) {
		close_fd(fd);
		return -ENOMEM;
	}
	cap_raise(elevated->cap_effective, CAP_SYS_ADMIN);

	memset(&regs, 0, sizeof(regs));
#ifdef CONFIG_X86_64
	regs.di = (unsigned long)fd;
	regs.si = CLONE_NEWPID;
#else
	regs.regs[0] = (unsigned long)fd;
	regs.regs[1] = CLONE_NEWPID;
#endif
	old = override_creds(elevated);
	err = (int)host_setns(&regs);
	revert_creds(old);
	put_cred(elevated);
	close_fd(fd);
	return err;
}

static struct file *open_child_pidns_file(pid_t outer_pid)
{
	char path[64];
	struct cred *elevated;
	const struct cred *old;
	struct file *f;

	snprintf(path, sizeof(path), "/proc/%d/ns/pid", outer_pid);
	elevated = prepare_creds();
	if (!elevated)
		return ERR_PTR(-ENOMEM);
	cap_raise(elevated->cap_effective, CAP_SYS_PTRACE);
	old = override_creds(elevated);
	f = filp_open(path, O_RDONLY | O_CLOEXEC, 0);
	revert_creds(old);
	put_cred(elevated);
	if (IS_ERR(f))
		return f;
	if (file_inode(f)->i_sb->s_magic != NSFS_MAGIC) {
		fput(f);
		return ERR_PTR(-EINVAL);
	}
	return f;
}

static struct file *setup_image_shmem(const char *name, size_t size)
{
#ifdef EMPTY_VMA_FLAGS
	if (__same_type(typeof(&shmem_file_setup),
			struct file *(*)(const char *, loff_t, unsigned long))) {
		struct file *(*fn)(const char *, loff_t, unsigned long) =
			(void *)shmem_file_setup;
		return fn(name, size, 0);
	} else {
		struct file *(*fn)(const char *, loff_t, vma_flags_t) =
			(void *)shmem_file_setup;
		return fn(name, size, EMPTY_VMA_FLAGS);
	}
#else
	return shmem_file_setup(name, size, 0);
#endif
}

static int upload_static_image(struct session *s, const struct ukn_pid1_image __user *uarg,
			       const char *name, u32 max_len, struct file **slot,
			       int root_ok_ret)
{
	struct ukn_root *root = s->root;
	struct ukn_pid1_image img;
	void *buf;
	struct file *f, *ro;
	loff_t pos = 0;
	ssize_t wrote;
	int err;

	if (!s->is_root)
		return 0;
	if (copy_from_user(&img, uarg, sizeof(img)))
		return -EFAULT;
	if (img.reserved || !img.addr || !img.len || img.len > max_len)
		return -EINVAL;
	if (READ_ONCE(root->stopped))
		return -ESHUTDOWN;
	if (READ_ONCE(*slot))
		return -EALREADY;

	buf = kvmalloc(img.len, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (copy_from_user(buf, u64_to_user_ptr(img.addr), img.len)) {
		kvfree(buf);
		return -EFAULT;
	}
	f = setup_image_shmem(name, img.len);
	if (IS_ERR(f)) {
		kvfree(buf);
		return PTR_ERR(f);
	}
	wrote = kernel_write(f, buf, img.len, &pos);
	kvfree(buf);
	if (wrote != img.len) {
		fput(f);
		return wrote < 0 ? (int)wrote : -EIO;
	}
	file_inode(f)->i_mode = S_IFREG | 0555;
	ro = dentry_open(&f->f_path, O_RDONLY, current_cred());
	fput(f);
	if (IS_ERR(ro))
		return PTR_ERR(ro);
	err = ukn_check_image(ro, false);
	if (err) {
		fput(ro);
		return err;
	}

	spin_lock(&root->spawn_lock);
	if (root->stopped) {
		err = -ESHUTDOWN;
	} else if (*slot) {
		err = -EALREADY;
	} else {
		*slot = ro;
		ro = NULL;
		err = root_ok_ret;
	}
	spin_unlock(&root->spawn_lock);
	if (ro)
		fput(ro);
	return err;
}

/* Upload libunkernel.so's embedded static uk-pid1 ELF into root->pid1_image.
 * Returns 1 for the root session (telling U0 to start its Spawner thread) and
 * 0 for delegated nested sessions (which share root->pid1_image and U0's Spawner).
 */
static int set_pid1_image(struct session *s, const struct ukn_pid1_image __user *uarg)
{
	return upload_static_image(s, uarg, "uk-pid1", 65536U, &s->root->pid1_image, 1);
}

/* Upload libunkernel.so's embedded static Native-Only kwbox ELF into root->kwbox_image. */
static int set_kwbox_image(struct session *s, const struct ukn_pid1_image __user *uarg)
{
	return upload_static_image(s, uarg, "uk-kwbox", 4U * 1024U * 1024U,
				   &s->root->kwbox_image, 0);
}

/* Stage an ELF executable from the session owner's memory (e.g. Guest tmpfs or
 * memfd_create() image) into a read-only Host shmem file validated with
 * ukn_check_image_ex(). Returns an opaque handle consumed once by
 * UKN_LAUNCH_NATIVE or UKN_STAGE_EXEC, working identically across nesting.
 */
static int stage_memfd_ioctl(struct session *s, struct ukn_stage_memfd __user *uarg)
{
	struct ukn_stage_memfd sm;
	struct file *f = NULL, *ro = NULL;
	void *chunk = NULL;
	loff_t pos = 0;
	u32 remaining, id = 0;
	int err;

	if (copy_from_user(&sm, uarg, sizeof(sm)))
		return -EFAULT;
	if (sm.reserved || (sm.flags & ~UKN_MEMFD_F_DROP))
		return -EINVAL;
	if (sm.flags & UKN_MEMFD_F_DROP) {
		struct file *old = NULL;

		if (take_staged_memfd(s, sm.handle, &old) == 0)
			fput(old);
		return 0;
	}
	if (!sm.addr || !sm.len || sm.len > UKN_MEMFD_MAX_SIZE)
		return -EINVAL;
	if (READ_ONCE(s->stopped) || READ_ONCE(s->root->stopped))
		return -ESHUTDOWN;

	chunk = kmalloc(65536U, GFP_KERNEL);
	if (!chunk)
		return -ENOMEM;
	f = setup_image_shmem("uk-memexec", sm.len);
	if (IS_ERR(f)) {
		kfree(chunk);
		return PTR_ERR(f);
	}
	remaining = sm.len;
	while (remaining) {
		u32 step = min_t(u32, remaining, 65536U);
		ssize_t wrote;

		if (copy_from_user(chunk, u64_to_user_ptr(sm.addr + pos), step)) {
			err = -EFAULT;
			goto err_f;
		}
		wrote = kernel_write(f, chunk, step, &pos);
		if (wrote != step) {
			err = wrote < 0 ? (int)wrote : -EIO;
			goto err_f;
		}
		remaining -= step;
	}
	kfree(chunk);
	chunk = NULL;

	file_inode(f)->i_mode = S_IFREG | 0555;
	ro = dentry_open(&f->f_path, O_RDONLY, current_cred());
	fput(f);
	f = NULL;
	if (IS_ERR(ro))
		return PTR_ERR(ro);
	err = ukn_check_image_ex(ro, true, s->has_rootfs);
	if (err) {
		fput(ro);
		return err;
	}
	err = xa_alloc(&s->staged_memfds, &id, ro,
		       XA_LIMIT(0, UKN_MEMFD_MAX_SLOTS - 1), GFP_KERNEL);
	if (err) {
		fput(ro);
		return err;
	}
	sm.handle = UKN_MEMFD_HANDLE_BASE + id;
	if (copy_to_user(uarg, &sm, sizeof(sm))) {
		struct file *old = xa_erase(&s->staged_memfds, id);

		if (old)
			fput(old);
		return -EFAULT;
	}
	return 0;

err_f:
	kfree(chunk);
	if (f)
		fput(f);
	return err;
}

static void free_spawn_work_resources(struct ukn_spawn_work *w)
{
	ukn_unpin_image(&w->exe_file);
	kvfree(w->strings);
	w->strings = NULL;
}

static void rollback_unattached_work(struct ukn_spawn_work *w)
{
	struct session *s = w->session;

	if (w->binding && !w->binding_attached) {
		struct binding *b = w->binding;

		w->binding = NULL;
		spin_lock(&s->lock);
		release_index(b);
		spin_unlock(&s->lock);
		ukn_unpin_image(&b->image);
		put_runtime(b->runtime, false);
		kfree(b);
	}
	if (w->pns) {
		struct ukn_pidns *pns = w->pns;

		w->pns = NULL;
		if (!w->binding_attached) {
			spin_lock(&s->pidns_lock);
			if (w->op == UKN_SPAWN_OP_TAKEOVER)
				pns->takeover_in_flight = false;
			pidns_put_task_locked(pns);
			spin_unlock(&s->pidns_lock);
		}
		kref_put(&pns->refs, free_pidns);
	}
}

/* Any session Sk (root S0 or nested Sk) calls UKN_LAUNCH_NATIVE to start a
 * Native process in a flat Level-1 Host pidns owned by U0.
 * Phase 1 (resolve_exec_file) runs on Sk's launcher thread without touching
 * root->spawn_queue (strict DAG -> deadlock free at any nesting depth).
 */
static int launch_native(struct session *s, const struct ukn_launch_native __user *uarg)
{
	struct ukn_root *root = s->root;
	struct ukn_launch_native ln;
	struct file *exe_file = NULL;
	struct runtime_files *rt = NULL;
	struct binding *child = NULL;
	struct ukn_spawn_work *w = NULL;
	char *strings = NULL;
	unsigned long flags;
	int err;

	if (copy_from_user(&ln, uarg, sizeof(ln)))
		return -EFAULT;
	if (ln.slot >= s->task_limit)
		return -EAGAIN;
	if (!ln.generation || (ln.streams & ~UKN_STREAMS_MASK) ||
	    !ln.guest_pidns_id || !ln.target_pid || ln.target_pid >= PID_MAX_LIMIT ||
	    !ln.argc || !ln.bytes || ln.bytes > UKN_ARG_MAX ||
	    (u64)ln.argc + ln.envc > min_t(u32, ln.bytes, UKN_ARG_MAX / sizeof(char *)) ||
	    !ln.strings || (ln.exe_fd < 0 && ln.exe_fd != UKN_LAUNCH_KWBOX))
		return -EINVAL;
	if (READ_ONCE(s->stopped) || READ_ONCE(root->stopped))
		return -ESHUTDOWN;
	if (!READ_ONCE(root->pid1_image))
		return -ENODEV;

	/* Phase 1: resolve executable FD through outer sessions (if nested),
	 * or use the pre-validated read-only embedded kwbox shmem image.
	 */
	if (ln.exe_fd == UKN_LAUNCH_KWBOX) {
		spin_lock_irqsave(&root->spawn_lock, flags);
		if (root->kwbox_image)
			exe_file = get_file(root->kwbox_image);
		spin_unlock_irqrestore(&root->spawn_lock, flags);
		if (!exe_file)
			return -ENODEV;
		err = deny_write_access(exe_file);
		if (err) {
			fput(exe_file);
			return err;
		}
	} else if (ln.exe_fd >= 0 && is_staged_memfd_handle((u32)ln.exe_fd)) {
		err = take_staged_memfd(s, (u32)ln.exe_fd, &exe_file);
		if (err)
			return err;
		err = deny_write_access(exe_file);
		if (err) {
			fput(exe_file);
			return err;
		}
	} else {
		err = resolve_exec_file(ln.exe_fd, &exe_file);
		if (err)
			return err;
		if (!S_ISREG(file_inode(exe_file)->i_mode) ||
		    !(exe_file->f_mode & FMODE_READ) || (exe_file->f_mode & FMODE_WRITE)) {
			fput(exe_file);
			return -EACCES;
		}
		err = deny_write_access(exe_file);
		if (err) {
			fput(exe_file);
			return err;
		}
		err = ukn_check_image_ex(exe_file, true, s->has_rootfs);
		if (err) {
			ukn_unpin_image(&exe_file);
			return err;
		}
	}

	strings = kvmalloc(ln.bytes, GFP_KERNEL);
	if (!strings) {
		ukn_unpin_image(&exe_file);
		return -ENOMEM;
	}
	if (copy_from_user(strings, u64_to_user_ptr(ln.strings), ln.bytes)) {
		err = -EFAULT;
		goto err_strings;
	}

	rt = new_runtime();
	if (!rt) {
		err = -ENOMEM;
		goto err_strings;
	}
	child = new_binding(s, ln.slot, ln.generation);
	if (!child) {
		err = -ENOMEM;
		goto err_rt;
	}
	child->runtime = rt;
	rt = NULL;

	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w) {
		err = -ENOMEM;
		goto err_child;
	}
	INIT_LIST_HEAD(&w->link);
	init_completion(&w->done);
	init_completion(&w->exec_done);
	w->session = s;
	w->binding = child;
	w->exe_file = exe_file;
	w->strings = strings;
	w->work_id = atomic64_inc_return(&next_id);
	w->guest_pidns_id = ln.guest_pidns_id;
	w->blocked = ln.blocked;
	w->ignored = ln.ignored;
	w->slot = ln.slot;
	w->generation = ln.generation;
	w->streams = ln.streams;
	w->target_pid = ln.target_pid;
	w->argc = ln.argc;
	w->envc = ln.envc;
	w->bytes = ln.bytes;
	exe_file = NULL;
	strings = NULL;

	/* Reserve the slot in s->bound before enqueueing onto root->spawn_queue. */
	spin_lock(&s->lock);
	err = reserve_binding(child);
	spin_unlock(&s->lock);
	if (err) {
		xa_release(&s->bound, child->slot);
		put_runtime(child->runtime, false);
		kfree(child);
		free_spawn_work_resources(w);
		kfree(w);
		return err;
	}
	child = NULL;

	/* Phase 2: enqueue for U0 Level-0 Spawner and wait for completion. */
	spin_lock_irqsave(&root->spawn_lock, flags);
	if (root->stopped || READ_ONCE(s->stopped)) {
		spin_unlock_irqrestore(&root->spawn_lock, flags);
		rollback_unattached_work(w);
		free_spawn_work_resources(w);
		kfree(w);
		return -ESHUTDOWN;
	}
	list_add_tail(&w->link, &root->spawn_queue);
	wake_up(&root->spawn_wq);
	spin_unlock_irqrestore(&root->spawn_lock, flags);

	/* Wait uninterruptibly for U0 Spawner (stop_session wakes done). */
	wait_for_completion(&w->done);
	err = w->result;
	free_spawn_work_resources(w);
	kfree(w);
	return err;

err_child:
	xa_release(&s->bound, child->slot);
	put_runtime(child->runtime, false);
	kfree(child);
err_rt:
	put_runtime(rt, false);
err_strings:
	kvfree(strings);
	ukn_unpin_image(&exe_file);
	return err;
}

static bool spawn_ready(struct ukn_root *root)
{
	bool ready;
	unsigned long flags;

	spin_lock_irqsave(&root->spawn_lock, flags);
	ready = root->stopped || !list_empty(&root->reap_queue) ||
		(!root->current_work && !list_empty(&root->spawn_queue));
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	return ready;
}

static void finish_work_with_error(struct ukn_root *root, struct ukn_spawn_work *w, int err)
{
	unsigned long flags;

	spin_lock_irqsave(&root->spawn_lock, flags);
	if (root->current_work == w)
		root->current_work = NULL;
	xa_erase(&root->active_works, w->work_id);
	spin_unlock_irqrestore(&root->spawn_lock, flags);

	rollback_unattached_work(w);
	w->result = err;
	complete(&w->done);
}

/* Dequeue next reap or spawn task for the single U0 Level-0 Spawner thread.
 * Serializing pidns lookup/creation here eliminates all concurrent pidns
 * creation races.
 */
static int spawn_next(struct session *s, struct ukn_spawn_task __user *uarg)
{
	struct ukn_root *root = s->root;
	struct ukn_spawn_task task;
	int err;

	if (!s->is_root || lookup(current))
		return -EPERM;
	if (copy_from_user(&task, uarg, sizeof(task)))
		return -EFAULT;

	for (;;) {
		struct ukn_reap_node *rn = NULL;
		struct ukn_spawn_work *w = NULL;
		struct session *ws;
		struct ukn_pidns *pns = NULL, *new_pns = NULL;
		unsigned long flags;

		err = wait_event_interruptible(root->spawn_wq, spawn_ready(root));
		if (err)
			return err;

		spin_lock_irqsave(&root->spawn_lock, flags);
		if (!list_empty(&root->reap_queue)) {
			rn = list_first_entry(&root->reap_queue, struct ukn_reap_node, link);
			list_del_init(&rn->link);
		} else if (root->stopped) {
			spin_unlock_irqrestore(&root->spawn_lock, flags);
			return -ESHUTDOWN;
		} else if (!root->current_work && !list_empty(&root->spawn_queue)) {
			w = list_first_entry(&root->spawn_queue, struct ukn_spawn_work, link);
			list_del_init(&w->link);
			root->current_work = w;
		}
		spin_unlock_irqrestore(&root->spawn_lock, flags);

		if (rn) {
			pid_t rpid = rn->outer_pid;
			u64 pns_id = rn->pns_id;
			struct ukn_pidns *opns = rn->owner_pns;
			struct binding *ob = rn->owner_binding;

			if (opns)
				kref_put(&opns->refs, free_pidns);
			if (ob)
				release_binding(ob);
			task.op = UKN_SPAWN_OP_REAP;
			task.reap_pid = rpid;
			task.pns_id = pns_id;
			task.work_id = 0;
			task.exe_fd = -1;
			task.flags = 0;
			return copy_to_user(uarg, &task, sizeof(task)) ? -EFAULT : 0;
		}
		if (!w)
			continue;

		ws = w->session;
		if (READ_ONCE(ws->stopped) || READ_ONCE(root->stopped)) {
			finish_work_with_error(root, w, -ESHUTDOWN);
			continue;
		}
		if (w->bytes > task.strings_cap || !task.strings_buf) {
			finish_work_with_error(root, w, -E2BIG);
			continue;
		}

		/* Classify Scenario A / B / C under ws->pidns_lock. */
		err = 0;
		spin_lock(&ws->pidns_lock);
		pns = xa_load(&ws->pidns_table, w->guest_pidns_id);
		if (pns && !pns->dying) {
			if (w->target_pid == 1) {
				if (pns->has_anchor && !pns->takeover_in_flight) {
					pns->takeover_in_flight = true;
					pns->active_tasks++;
					kref_get(&pns->refs);
					w->pns = pns;
					w->op = UKN_SPAWN_OP_TAKEOVER;
				} else {
					err = -EEXIST;
				}
			} else {
				pns->active_tasks++;
				kref_get(&pns->refs);
				w->pns = pns;
				w->op = UKN_SPAWN_OP_CHILD;
			}
		} else {
			pns = NULL;
			if (ws->pidns_count >= ws->task_limit)
				err = -EAGAIN;
		}
		spin_unlock(&ws->pidns_lock);

		if (err) {
			finish_work_with_error(root, w, err);
			continue;
		}

		if (!pns) {
			bool have_reap;

			/* Drain any in-flight pidns teardown so dying anchors are
			 * SIGKILLed and reaped before spawning a new anchor (avoids
			 * transient RLIMIT_NPROC overlap on sequential workloads).
			 */
			flush_workqueue(pidns_wq);
			spin_lock_irqsave(&root->spawn_lock, flags);
			have_reap = !list_empty(&root->reap_queue);
			if (have_reap) {
				root->current_work = NULL;
				list_add(&w->link, &root->spawn_queue);
			}
			spin_unlock_irqrestore(&root->spawn_lock, flags);
			if (have_reap)
				continue;

			new_pns = alloc_pidns(ws, w->guest_pidns_id);
			if (!new_pns) {
				finish_work_with_error(root, w, -ENOMEM);
				continue;
			}
			if (xa_reserve(&ws->pidns_table, w->guest_pidns_id, GFP_KERNEL)) {
				kref_put(&new_pns->refs, free_pidns);
				finish_work_with_error(root, w, -ENOMEM);
				continue;
			}
			spin_lock(&ws->pidns_lock);
			if (READ_ONCE(ws->stopped)) {
				err = -ESHUTDOWN;
			} else if (ws->pidns_count >= ws->task_limit) {
				err = -EAGAIN;
			} else {
				void *old_ent = xa_store(&ws->pidns_table, w->guest_pidns_id,
							 new_pns, GFP_NOWAIT);
				if (xa_is_err(old_ent)) {
					err = xa_err(old_ent);
				} else {
					new_pns->active_tasks = 1;
					ws->pidns_count++;
					atomic_inc(&nr_pidns_active);
					atomic_inc(&nr_pidns_created);
					kref_get(&new_pns->refs);
					w->pns = new_pns;
					if (w->target_pid == 1) {
						new_pns->init_is_native = true;
						new_pns->has_anchor = false;
						w->op = UKN_SPAWN_OP_CHILD;
						w->flags = UKN_SPAWN_F_NEW_PIDNS;
					} else {
						new_pns->has_anchor = true;
						new_pns->init_is_native = false;
						w->op = UKN_SPAWN_OP_ANCHOR;
					}
					new_pns = NULL;
				}
			}
			spin_unlock(&ws->pidns_lock);
			if (err) {
				xa_release(&ws->pidns_table, w->guest_pidns_id);
				kref_put(&new_pns->refs, free_pidns);
				finish_work_with_error(root, w, err);
				continue;
			}
		}

		if (copy_to_user(u64_to_user_ptr(task.strings_buf), w->strings, w->bytes)) {
			finish_work_with_error(root, w, -EFAULT);
			return -EFAULT;
		}

		err = xa_insert(&root->active_works, w->work_id, w, GFP_KERNEL);
		if (err) {
			finish_work_with_error(root, w, err);
			continue;
		}

		task.work_id = w->work_id;
		task.pns_id = w->pns->pns_id;
		task.blocked = w->blocked;
		task.ignored = w->ignored;
		task.op = w->op;
		task.target_pid = w->target_pid;
		task.argc = w->argc;
		task.envc = w->envc;
		task.bytes = w->bytes;
		task.flags = w->flags;
		task.reap_pid = 0;
		task.exe_fd = -1;

		if (w->op == UKN_SPAWN_OP_TAKEOVER) {
			int fd = get_unused_fd_flags(O_CLOEXEC);

			if (fd < 0) {
				finish_work_with_error(root, w, fd);
				continue;
			}
			fd_install(fd, get_file(w->exe_file));
			task.exe_fd = fd;
		}

		if (copy_to_user(uarg, &task, sizeof(task))) {
			if (task.exe_fd >= 0)
				close_fd(task.exe_fd);
			finish_work_with_error(root, w, -EFAULT);
			return -EFAULT;
		}
		return 0;
	}
}

/* Fork a flat Level-1 PIDNS Anchor child from U0 Spawner.
 * Returns outer_pid > 0 in U0 Spawner and 0 in the Anchor child.
 */
static long spawn_anchor(struct session *s, struct ukn_spawn_task __user *uarg)
{
	struct ukn_root *root = s->root;
	struct ukn_spawn_task task;
	struct ukn_spawn_work *w;
	struct ukn_pidns *pns;
	struct kernel_clone_args kargs = {
		.flags = CLONE_NEWPID,
		.exit_signal = SIGCHLD,
	};
	struct cred *elevated;
	const struct cred *orig, *old;
	struct file *ns_file;
	struct pid *anchor_pid;
	unsigned long flags;
	pid_t pid;

	if (!s->is_root || lookup(current))
		return -EPERM;
	if (copy_from_user(&task, uarg, sizeof(task)))
		return -EFAULT;

	spin_lock_irqsave(&root->spawn_lock, flags);
	w = xa_load(&root->active_works, task.work_id);
	if (!w || w != root->current_work || w->op != UKN_SPAWN_OP_ANCHOR || !w->pns)
		w = NULL;
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	if (!w)
		return -ENOENT;
	pns = w->pns;

	elevated = prepare_creds();
	if (!elevated)
		return -ENOMEM;
	cap_raise(elevated->cap_effective, CAP_SYS_ADMIN);
	orig = get_cred(current_cred());

	spin_lock_irqsave(&root->spawn_lock, flags);
	root->fork_parent = current;
	root->fork_orig_cred = orig;
	root->fork_binding = NULL;
	root->fork_pns = pns;
	root->fork_work = NULL;
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	atomic_inc(&nr_active_spawns);

	old = override_creds(elevated);
	pid = run_clone(&kargs);
	revert_creds(old);
	put_cred(elevated);

	atomic_dec(&nr_active_spawns);
	spin_lock_irqsave(&root->spawn_lock, flags);
	if (root->fork_parent == current) {
		root->fork_parent = NULL;
		root->fork_orig_cred = NULL;
		root->fork_pns = NULL;
	}
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	put_cred(orig);

	if (pid <= 0)
		return pid;

	ns_file = open_child_pidns_file(pid);
	if (IS_ERR(ns_file)) {
		struct pid *p = find_get_pid(pid);

		if (p) {
			kill_pid(p, SIGKILL, 1);
			put_pid(p);
		}
		return PTR_ERR(ns_file);
	}
	anchor_pid = find_get_pid(pid);
	if (!anchor_pid) {
		fput(ns_file);
		return -ESRCH;
	}

	spin_lock(&w->session->pidns_lock);
	pns->anchor_tgid = anchor_pid;
	pns->init_tgid = get_pid(anchor_pid);
	pns->ns = ns_of_pid(anchor_pid);
	pns->pidns_file = ns_file;
	pns->anchor_outer_pid = pid;
	spin_unlock(&w->session->pidns_lock);

	spin_lock_irqsave(&root->spawn_lock, flags);
	if (root->pending_anchor_tgid)
		put_pid(root->pending_anchor_tgid);
	root->pending_anchor_tgid = get_pid(anchor_pid);
	spin_unlock_irqrestore(&root->spawn_lock, flags);

	task.reap_pid = pid;
	if (copy_to_user(uarg, &task, sizeof(task)))
		return -EFAULT;
	return pid;
}

/* Fork a Native initial launcher into an existing Level-1 pidns (with set_tid)
 * or into a brand-new Level-1 pidns as PID 1 (Scenario B, UKN_SPAWN_F_NEW_PIDNS).
 * Returns outer_pid > 0 in U0 Spawner and 0 in the child launcher.
 */
static long spawn_child(struct session *s, struct ukn_spawn_task __user *uarg)
{
	struct ukn_root *root = s->root;
	struct ukn_spawn_task task;
	struct ukn_spawn_work *w;
	struct ukn_pidns *pns;
	struct kernel_clone_args kargs;
	struct cred *elevated;
	const struct cred *orig, *old;
	pid_t tid, pid = -EINVAL;
	bool new_pidns;
	unsigned long flags;
	int err, attempt;

	if (!s->is_root || lookup(current))
		return -EPERM;
	if (copy_from_user(&task, uarg, sizeof(task)))
		return -EFAULT;

	spin_lock_irqsave(&root->spawn_lock, flags);
	w = xa_load(&root->active_works, task.work_id);
	if (!w || w != root->current_work || !w->pns || !w->binding || w->binding_attached ||
	    (w->op != UKN_SPAWN_OP_CHILD && w->op != UKN_SPAWN_OP_ANCHOR))
		w = NULL;
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	if (!w)
		return -ENOENT;
	pns = w->pns;
	new_pidns = !!(w->flags & UKN_SPAWN_F_NEW_PIDNS);

	if (!new_pidns) {
		if (!pidns_is_valid_target(root, pns) || !pns->pidns_file)
			return -EPERM;
		err = host_setns_file(pns->pidns_file);
		if (err)
			return err;
	}

	tid = (pid_t)w->target_pid;
	orig = get_cred(current_cred());

	/* Pin a dedicated image ref on w->binding so on_exec / unbind can
	 * uniformly call ukn_unpin_image(&b->image).
	 */
	if (!w->binding->image) {
		struct file *img = get_file(w->exe_file);

		err = deny_write_access(img);
		if (err) {
			fput(img);
			put_cred(orig);
			if (!new_pidns)
				host_setns_file(root->owner_pidns_file);
			return err;
		}
		w->binding->image = img;
	}

	for (attempt = 0; attempt < 2; attempt++) {
		memset(&kargs, 0, sizeof(kargs));
		if (new_pidns) {
			kargs.flags = CLONE_NEWPID;
			kargs.exit_signal = SIGCHLD;
		} else {
			kargs.flags = 0;
			kargs.exit_signal = SIGCHLD;
			kargs.set_tid = &tid;
			kargs.set_tid_size = 1;
		}

		elevated = prepare_creds();
		if (!elevated) {
			pid = -ENOMEM;
			break;
		}
		cap_raise(elevated->cap_effective,
			  new_pidns ? CAP_SYS_ADMIN : CAP_CHECKPOINT_RESTORE);

		spin_lock_irqsave(&root->spawn_lock, flags);
		root->fork_parent = current;
		root->fork_orig_cred = orig;
		root->fork_binding = w->binding;
		root->fork_pns = pns;
		root->fork_work = w;
		spin_unlock_irqrestore(&root->spawn_lock, flags);
		atomic_inc(&nr_active_spawns);

		old = override_creds(elevated);
		pid = run_clone(&kargs);
		revert_creds(old);
		put_cred(elevated);

		atomic_dec(&nr_active_spawns);
		spin_lock_irqsave(&root->spawn_lock, flags);
		if (root->fork_parent == current) {
			root->fork_parent = NULL;
			root->fork_orig_cred = NULL;
			root->fork_binding = NULL;
			root->fork_pns = NULL;
			root->fork_work = NULL;
		}
		spin_unlock_irqrestore(&root->spawn_lock, flags);

		if (pid != -EEXIST || new_pidns)
			break;
		atomic_inc(&nr_set_tid_retries);
		if (attempt == 0)
			usleep_range(50, 150);
	}
	put_cred(orig);

	if (pid == 0)
		return 0; /* Child returns directly without touching parent's nsproxy! */

	if (!new_pidns)
		host_setns_file(root->owner_pidns_file);

	if (pid < 0)
		return pid;

	if (new_pidns) {
		struct file *ns_file = open_child_pidns_file(pid);
		struct pid *init_pid;

		if (IS_ERR(ns_file)) {
			struct pid *p = find_get_pid(pid);

			if (p) {
				kill_pid(p, SIGKILL, 1);
				put_pid(p);
			}
			return PTR_ERR(ns_file);
		}
		init_pid = find_get_pid(pid);
		if (!init_pid) {
			fput(ns_file);
			return -ESRCH;
		}
		spin_lock(&w->session->pidns_lock);
		pns->init_tgid = init_pid;
		pns->ns = ns_of_pid(init_pid);
		pns->pidns_file = ns_file;
		spin_unlock(&w->session->pidns_lock);
	}

	task.reap_pid = pid;
	if (copy_to_user(uarg, &task, sizeof(task)))
		return -EFAULT;
	return pid;
}

/* Called by newly forked Anchor (work_id == UKN_SETUP_PID1_FD), by newly forked
 * child launcher (work_id > 0), or by uk-pid1 Anchor during Scenario C takeover
 * (work_id > 0 to bind & install streams, work_id == 0 to roll back on execveat error).
 */
static int spawn_setup(struct session *s, u64 work_id)
{
	struct ukn_root *root = s->root;
	struct ukn_spawn_work *w;
	struct binding *b;
	unsigned long flags;
	int err, fd;

	if (!s->is_root)
		return -EPERM;

	/* Special case 1: freshly forked Anchor fetches an O_CLOEXEC FD to uk-pid1 shmem. */
	if (work_id == UKN_SETUP_PID1_FD) {
		struct file *img = NULL;
		bool match = false;

		spin_lock_irqsave(&root->spawn_lock, flags);
		if (root->pending_anchor_tgid &&
		    root->pending_anchor_tgid == task_tgid(current)) {
			match = true;
			put_pid(root->pending_anchor_tgid);
			root->pending_anchor_tgid = NULL;
			if (root->pid1_image)
				img = get_file(root->pid1_image);
		}
		spin_unlock_irqrestore(&root->spawn_lock, flags);
		if (!match)
			return -EPERM;
		if (!img)
			return -ENOENT;
		fd = get_unused_fd_flags(O_CLOEXEC);
		if (fd < 0) {
			fput(img);
			return fd;
		}
		fd_install(fd, img);
		return fd;
	}

	/* Special case 2: uk-pid1 takeover rollback after execveat failure (stay alive!). */
	if (work_id == 0) {
		struct ukn_pidns *old_pns;

		rcu_read_lock();
		b = lookup(current);
		rcu_read_unlock();
		if (!b || b->state != BIND_RESERVED || !b->is_takeover)
			return -EPERM;
		w = b->spawn_work;
		spin_lock(&bind_lock);
		spin_lock(&b->session->lock);
		hash_del_rcu(&b->node);
		b->spawn_work = NULL;
		b->is_takeover = false;
		old_pns = b->pidns;
		b->pidns = NULL;
		if (w)
			w->binding_attached = false;
		spin_unlock(&b->session->lock);
		spin_unlock(&bind_lock);
		ukn_unpin_image(&b->image);
		if (old_pns)
			kref_put(&old_pns->refs, free_pidns);
		put_pid(b->tgid);
		b->tgid = NULL;
		b->thread = NULL;
		atomic_dec(&nr_bindings);
		kref_put(&b->session->refs, free_session);
		module_put(THIS_MODULE);
		restore_owner_rootfs(root);
		return 0;
	}

	/* Case 3: normal child launcher or Scenario C uk-pid1 takeover setup. */
	if (!task_no_new_privs(current) || !thread_group_leader(current) ||
	    !thread_group_empty(current))
		return -EPERM;

	spin_lock_irqsave(&root->spawn_lock, flags);
	w = xa_load(&root->active_works, work_id);
	if (!w || w != root->current_work)
		w = NULL;
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	if (!w)
		return -ENOENT;

	rcu_read_lock();
	b = lookup(current);
	rcu_read_unlock();

	if (w->op == UKN_SPAWN_OP_TAKEOVER) {
		struct ukn_pidns *pns = w->pns;
		struct session *ts = w->session;

		if (b || !pns || !pns->has_anchor ||
		    pns->anchor_tgid != task_tgid(current))
			return -EPERM;
		b = w->binding;
		if (!b || w->binding_attached)
			return -EBUSY;

		err = install_streams(b, w->streams);
		if (err)
			return err;

		spin_lock(&bind_lock);
		spin_lock(&ts->lock);
		if (ts->stopped || READ_ONCE(root->stopped)) {
			err = -ESHUTDOWN;
		} else {
			b->image = get_file(w->exe_file);
			/* Keep write denial pinned on b->image (separate from w->exe_file). */
			err = deny_write_access(b->image);
			if (err) {
				fput(b->image);
				b->image = NULL;
			} else {
				kref_get(&pns->refs);
				b->pidns = pns;
				b->is_takeover = true;
				b->spawn_work = w;
				b->reap_outer_pid = pns->anchor_outer_pid;
				attach_binding(b, current);
				w->binding_attached = true;
			}
		}
		spin_unlock(&ts->lock);
		spin_unlock(&bind_lock);
		if (err) {
			close_fd(0);
			close_fd(1);
			close_fd(2);
			return err;
		}
		err = apply_session_rootfs(ts);
		if (err) {
			close_fd(0);
			close_fd(1);
			close_fd(2);
			return err;
		}
		return 0;
	}

	/* Child launcher already attached in on_fork as BIND_RESERVED. */
	if (!b || b != w->binding || b->state != BIND_RESERVED || b->is_takeover)
		return -EPERM;
	err = install_streams(b, w->streams);
	if (err)
		return err;
	err = apply_session_rootfs(b->session);
	if (err)
		return err;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;
	fd_install(fd, get_file(w->exe_file));
	return fd;
}

static int spawn_complete(struct session *s, const struct ukn_spawn_done __user *uarg)
{
	struct ukn_root *root = s->root;
	struct ukn_spawn_done done;
	struct ukn_spawn_work *w;
	unsigned long flags;
	int err;

	if (!s->is_root || lookup(current))
		return -EPERM;
	if (copy_from_user(&done, uarg, sizeof(done)))
		return -EFAULT;
	if (done.reserved || !done.work_id)
		return -EINVAL;

	spin_lock_irqsave(&root->spawn_lock, flags);
	w = xa_load(&root->active_works, done.work_id);
	if (!w || w != root->current_work)
		w = NULL;
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	if (!w)
		return -ENOENT;

	err = done.error;
	if (err == -EEXIST)
		atomic_inc(&nr_set_tid_collisions);
	if (!err) {
		if (!w->binding_attached) {
			err = -EIO;
		} else {
			/* Wait for on_exec() or premature unbind() to settle. */
			if (wait_for_completion_killable(&w->exec_done))
				err = -EINTR;
			else if (!w->exec_ok)
				err = -EIO;
		}
	} else if (w->binding_attached) {
		/* Child died before execveat; wait for on_exit() -> unbind() to clear spawn_work. */
		wait_for_completion_timeout(&w->exec_done, msecs_to_jiffies(2000));
	}

	spin_lock_irqsave(&root->spawn_lock, flags);
	if (root->current_work == w)
		root->current_work = NULL;
	xa_erase(&root->active_works, w->work_id);
	if (root->pending_anchor_tgid && err) {
		put_pid(root->pending_anchor_tgid);
		root->pending_anchor_tgid = NULL;
	}
	spin_unlock_irqrestore(&root->spawn_lock, flags);

	rollback_unattached_work(w);
	w->result = err;
	complete(&w->done);
	return 0;
}

/* Tear down all active pidns entries of a stopping session. */
static void stop_session_pidns(struct session *s)
{
	struct ukn_pidns *pns;
	unsigned long idx;

	spin_lock(&s->pidns_lock);
	xa_for_each(&s->pidns_table, idx, pns) {
		if (!pns->dying) {
			pns->dying = true;
			xa_erase(&s->pidns_table, idx);
			s->pidns_count--;
			queue_work(pidns_wq, &pns->teardown_work);
		}
	}
	spin_unlock(&s->pidns_lock);
}

/* Cancel any queued spawn works belonging to a stopping session (or all if root). */
static void cancel_session_spawn_works(struct session *s, bool stopping_root)
{
	struct ukn_root *root = s->root;
	LIST_HEAD(aborted);
	LIST_HEAD(drained_reaps);
	struct ukn_spawn_work *w, *tmp;
	struct ukn_reap_node *rn, *rtmp;
	unsigned long flags;

	spin_lock_irqsave(&root->spawn_lock, flags);
	if (stopping_root) {
		root->stopped = true;
		list_splice_init(&root->reap_queue, &drained_reaps);
	}
	list_for_each_entry_safe(w, tmp, &root->spawn_queue, link) {
		if (stopping_root || w->session == s) {
			list_del_init(&w->link);
			list_add_tail(&w->link, &aborted);
		}
	}
	if (stopping_root && root->current_work)
		complete_all(&root->current_work->exec_done);
	wake_up_all(&root->spawn_wq);
	spin_unlock_irqrestore(&root->spawn_lock, flags);

	list_for_each_entry_safe(rn, rtmp, &drained_reaps, link) {
		struct ukn_pidns *opns = rn->owner_pns;
		struct binding *ob = rn->owner_binding;

		list_del_init(&rn->link);
		if (opns)
			kref_put(&opns->refs, free_pidns);
		if (ob)
			release_binding(ob);
	}
	list_for_each_entry_safe(w, tmp, &aborted, link) {
		list_del_init(&w->link);
		rollback_unattached_work(w);
		w->result = -ESHUTDOWN;
		complete(&w->done);
	}
}

#endif
