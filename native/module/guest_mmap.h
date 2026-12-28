/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_MMAP_H
#define UKN_GUEST_MMAP_H

/* File release may run during teardown after the last binding is gone.
 * Do not wait for a guest response, allocate, or touch a task slot here.
 * A queued notification belongs to the session until read or stopped.
 */
static void drop_mapping(struct guest_mapping *map)
{
	struct session *s = map->session;

	spin_lock(&s->lock);
	if (s->stopped) {
		free_mapping(map);
	} else {
		map->event.req = (struct ukn_request) {
			.id = atomic64_inc_return(&next_id), .arch = APP_ARCH,
			.type = UKN_DROP_MAP, .result = map->token,
		};
		queue_event(s, &map->event, false);
	}
	spin_unlock(&s->lock);
	wake_up_all(&s->readable);
	kref_put(&s->refs, free_session);
}

static int mapping_release(struct inode *inode, struct file *file)
{
	struct guest_mapping *map = file->private_data;

	if (map->ring) {
		unpin_user_pages(map->ring, map->pinned_pages);
		kvfree(map->ring);
	}
	if (map->session)
		drop_mapping(map);
	else
		kfree(map); /* cancelled before the guest published a token */
	return 0;
}

/* vmf->pgoff includes the original offset even after a VMA split or
 * mremap. On a private write fault Linux copies the returned page into
 * its own anonymous COW page. On a read the PTE owns our page reference.
 * No extra cache survives MADV_DONTNEED or unmapping.
 */
static vm_fault_t mapping_fault(struct vm_fault *vmf)
{
	struct guest_mapping *map = vmf->vma->vm_file->private_data;
	struct session *s = map->session;
	struct ukn_response resp;
	struct binding *b;
	struct page *page;
	int err;

	if (vmf->vma->vm_mm != current->mm || fatal_signal_pending(current) ||
	    vmf->pgoff > MAX_LFS_FILESIZE >> PAGE_SHIFT)
		return VM_FAULT_SIGBUS;
	rcu_read_lock();
	b = lookup(current);
	rcu_read_unlock();
	if (!b || READ_ONCE(b->state) != BIND_ACTIVE || b->session != s ||
	    READ_ONCE(s->stopped))
		return VM_FAULT_SIGBUS;

	/* The fault owns its destination page. A nested transfer never
	 * borrows or overwrites the outer call's metadata or payload.
	 */
	if (b->fault)
		return VM_FAULT_SIGBUS;
	page = alloc_page(GFP_USER | __GFP_ACCOUNT);
	if (!page)
		return VM_FAULT_OOM;
	account_private(s, PAGE_SIZE);
	b->fault = page;
	atomic_inc(&nr_guest_faults);
	err = exchange_fault(b, vmf->pgoff << PAGE_SHIFT, map->token, &resp);
	b->fault = NULL;
	unaccount_private(s, PAGE_SIZE);
	if (err || resp.result) {
		__free_page(page);
		return VM_FAULT_SIGBUS;
	}
	flush_dcache_page(page);
	vmf->page = page;
	return 0;
}

static const struct vm_operations_struct mapping_vm_ops = {
	.fault = mapping_fault,
};

static int mapping_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct guest_mapping *map = file->private_data;

	if (map->ring) {
		unsigned long off = vma->vm_pgoff, addr;
		unsigned long limit = 2 + 2UL * map->ring_pages;

		if (map->linear) {
			if (off < map->first_pgoff)
				return -EINVAL;
			off -= map->first_pgoff;
			limit = map->ring_pages;
		}
		if (!(vma->vm_flags & VM_MAYSHARE) || (vma->vm_flags & VM_EXEC) ||
		    off >= limit || vma_pages(vma) > limit - off)
			return -EINVAL;
		if (!map->linear && (vma->vm_flags & VM_WRITE)) {
			if (map->user_producer ? !off : (off || vma_pages(vma) != 1))
				return -EPERM;
		}
		if (!(vma->vm_flags & VM_WRITE))
			vm_flags_clear(vma, VM_MAYWRITE);
		vm_flags_clear(vma, VM_MAYEXEC);
		vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
		for (addr = vma->vm_start; addr < vma->vm_end; addr += PAGE_SIZE, off++) {
			unsigned long idx = !map->linear && off >= 2 + map->ring_pages ?
					    off - map->ring_pages : off;
			int err = vm_insert_page(vma, addr, map->ring[idx]);

			if (err)
				return err;
		}
		return 0;
	}
	if (vma->vm_flags & VM_MAYSHARE)
		return -ENODEV;
	if (map->noexec) {
		if (vma->vm_flags & VM_EXEC)
			return -EPERM;
		vm_flags_clear(vma, VM_MAYEXEC);
	}
	vma->vm_ops = &mapping_vm_ops;
	return 0;
}

static const struct file_operations mapping_fops = {
	.owner = THIS_MODULE,
	.mmap = mapping_mmap,
	.release = mapping_release,
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
/* Linux 6.13+ marks anon_inodefs with SB_I_NOEXEC, which blocks PROT_EXEC on
 * private mappings of guest executable files (e.g. dlopen of a guest .so).
 * Back guest mappings with an internal pseudo-fs mount without SB_I_NOEXEC
 * so mapping_mmap() enforces the guest mount's own noexec policy.
 */
static int map_fs_init_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx = init_pseudo(fc, 0x756b6d70UL);

	if (!ctx)
		return -ENOMEM;
	fc->s_iflags &= ~SB_I_NOEXEC;
	return 0;
}

static struct file_system_type map_fs_type = {
	.name = "unkernel_map",
	.init_fs_context = map_fs_init_context,
	.kill_sb = kill_anon_super,
};

static struct vfsmount *map_mnt;
static struct inode *map_inode;

static int init_guest_map_fs(void)
{
	map_mnt = kern_mount(&map_fs_type);
	if (IS_ERR(map_mnt)) {
		int err = PTR_ERR(map_mnt);

		map_mnt = NULL;
		return err;
	}
	map_inode = new_inode(map_mnt->mnt_sb);
	if (!map_inode) {
		kern_unmount(map_mnt);
		map_mnt = NULL;
		return -ENOMEM;
	}
	map_inode->i_ino = get_next_ino();
	map_inode->i_mode = S_IFREG | 0555;
	map_inode->i_flags |= S_PRIVATE;
	return 0;
}

static void exit_guest_map_fs(void)
{
	flush_delayed_fput();
	iput(map_inode);
	map_inode = NULL;
	kern_unmount(map_mnt);
	map_mnt = NULL;
}

static struct file *alloc_mapping_file(struct guest_mapping *map)
{
	struct file *file;

	if (!fops_get(&mapping_fops))
		return ERR_PTR(-ENOENT);
	ihold(map_inode);
	file = alloc_file_pseudo(map_inode, map_mnt, "[unkernel-map]", O_RDONLY, &mapping_fops);
	if (IS_ERR(file)) {
		iput(map_inode);
		fops_put(&mapping_fops);
		return file;
	}
	file->private_data = map;
	return file;
}
#else
static int init_guest_map_fs(void) { return 0; }
static void exit_guest_map_fs(void) {}

static struct file *alloc_mapping_file(struct guest_mapping *map)
{
	return anon_inode_getfile("[unkernel-map]", &mapping_fops, map, O_RDONLY);
}
#endif

/* Never give the application a file for VM RAM. Pin just the requested linear
 * span, or the two position pages and a single BPF data extent. The VMA file owns these references.
 */
static int stage_ring_ioctl(struct session *s, const struct ukn_stage_ring __user *arg)
{
	struct ukn_stage_ring sm;
	struct guest_mapping *map;
	struct binding *b;
	struct file *file;
	unsigned int nr, kind;
	int err, pinned;

	if (copy_from_user(&sm, arg, sizeof(sm)))
		return -EFAULT;
	kind = sm.flags & ~(UKN_MMAP_F_SHARED_WRITE | UKN_MMAP_F_NOEXEC | UKN_MMAP_F_USER_PRODUCER);
	if ((sm.flags & UKN_MMAP_F_USER_PRODUCER) && kind != UKN_MMAP_F_RING)
		return -EINVAL;
	if (!sm.id || !sm.task || !sm.generation || sm.slot >= s->task_limit ||
	    !PAGE_ALIGNED(sm.positions) || !PAGE_ALIGNED(sm.ring_size) ||
	    !sm.ring_size || PAGE_SIZE != UKN_PAGE_SIZE || !(sm.flags & UKN_MMAP_F_NOEXEC) ||
	    (kind != UKN_MMAP_F_RING && kind != UKN_MMAP_F_PAGES && kind != UKN_MMAP_F_UMEM) ||
	    (kind == UKN_MMAP_F_RING && !is_power_of_2(sm.ring_size)))
		return -EINVAL;
	map = kzalloc(sizeof(*map), GFP_KERNEL);
	if (!map)
		return -ENOMEM;
	map->ring_pages = sm.ring_size >> PAGE_SHIFT;
	map->linear = kind != UKN_MMAP_F_RING;
	map->user_producer = sm.flags & UKN_MMAP_F_USER_PRODUCER;
	map->umem = kind == UKN_MMAP_F_UMEM;
	nr = map->ring_pages + (map->linear ? 0 : 2);
	map->pinned_pages = nr;
	map->ring = kvmalloc_array(nr, sizeof(*map->ring), GFP_KERNEL);
	if (!map->ring) {
		err = -ENOMEM;
		goto failed;
	}
	pinned = pin_user_pages_fast(sm.positions, nr, FOLL_WRITE | FOLL_LONGTERM, map->ring);
	if (pinned != nr) {
		err = pinned < 0 ? pinned : -EFAULT;
		if (pinned > 0)
			unpin_user_pages(map->ring, pinned);
		goto failed;
	}
	file = anon_inode_getfile("[unkernel-ring]", &mapping_fops, map,
				  sm.flags & UKN_MMAP_F_SHARED_WRITE ? O_RDWR : O_RDONLY);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		unpin_user_pages(map->ring, nr);
		goto failed;
	}
	spin_lock(&s->lock);
	b = bound_slot(s, sm.slot);
	if (s->stopped || !b || b->state != BIND_ACTIVE || b->req_state != UKN_REQ_AWAITING ||
	    b->generation != sm.generation || b->task != sm.task || b->staged_mmap ||
	    b->request.req.id != sm.id || b->request.req.nr != __NR_mmap) {
		spin_unlock(&s->lock);
		fput(file);
		return -ENOENT;
	}
	b->staged_mmap = file;
	spin_unlock(&s->lock);
	return 0;
failed:
	kvfree(map->ring);
	kfree(map);
	return err;
}

static int stage_mmap_ioctl(struct session *s, const struct ukn_stage_mmap __user *arg)
{
	struct ukn_stage_mmap sm;
	struct file *file = NULL;
	struct binding *b;
	int err;

	if (copy_from_user(&sm, arg, sizeof(sm)))
		return -EFAULT;
	if (!sm.id || !sm.task || !sm.generation || sm.slot >= s->task_limit || sm.fd < 0)
		return -EINVAL;
	err = resolve_exec_file(sm.fd, &file);
	if (err)
		return err;
	if (!S_ISREG(file_inode(file)->i_mode) || !(file->f_mode & FMODE_READ) ||
	    !!(file->f_mode & FMODE_WRITE) != !!(sm.flags & UKN_MMAP_F_SHARED_WRITE)) {
		fput(file);
		return -EACCES;
	}
	spin_lock(&s->lock);
	if (s->stopped) {
		err = -ESHUTDOWN;
	} else {
		b = bound_slot(s, sm.slot);
		if (!b || b->state != BIND_ACTIVE || b->req_state != UKN_REQ_AWAITING ||
		    b->generation != sm.generation || b->task != sm.task ||
		    b->request.req.id != sm.id || b->request.req.nr != __NR_mmap) {
			err = -ENOENT;
		} else {
			if (b->staged_mmap)
				fput(b->staged_mmap);
			b->staged_mmap = file;
			file = NULL;
			err = 0;
		}
	}
	spin_unlock(&s->lock);
	if (file)
		fput(file);
	return err;
}

/* Each accepted token gets its own anonymous file, never installed in
 * the task's FD table. VMA splits and moves retain the file independently
 * of close, unlink, or reuse of the original guest descriptor.
 * Caller retains io->placeholder across this call.
 */
static long guest_mmap(struct binding *b, const unsigned long *args)
{
	unsigned long flags = args[3] & ~(MAP_DENYWRITE | MAP_EXECUTABLE);
	struct file *file, *staged = NULL;
	struct ukn_response resp;
	struct guest_mapping *map;
	bool noexec;
	long result;
	int err;

	map = kzalloc(sizeof(*map), GFP_KERNEL);
	if (!map)
		return -ENOMEM;
	err = exchange_pull(b, UKN_SYSCALL, __NR_mmap, 0, 0, &resp);
	spin_lock(&b->session->lock);
	staged = b->staged_mmap;
	b->staged_mmap = NULL;
	spin_unlock(&b->session->lock);
	if (err || resp.result < 0) {
		if (staged)
			fput(staged);
		kfree(map);
		return err ?: resp.result;
	}
	noexec = !!(resp.arg & UKN_MMAP_F_NOEXEC);
	if (staged && staged->f_op == &mapping_fops) {
		kfree(map);
		map = staged->private_data;
		map->session = b->session;
		map->token = resp.result;
		map->first_pgoff = args[5] >> PAGE_SHIFT;
		kref_get(&map->session->refs);
		atomic_inc(&nr_guest_maps);
		atomic_inc(&nr_active_maps);
		if (resp.arg != UKN_MMAP_F_NOEXEC ||
		    (flags & MAP_TYPE) != MAP_SHARED || (flags & MAP_HUGETLB) ||
		    (args[2] & PROT_EXEC) || !!(args[2] & PROT_WRITE) != !!(staged->f_mode & FMODE_WRITE))
			result = -EPERM;
		else
			result = vm_mmap(staged, args[0], args[1], args[2], flags, args[5]);
		fput(staged);
		return result;
	}
	if (resp.arg & UKN_MMAP_F_HOST_BACKED) {
		bool shared = (flags & MAP_TYPE) == MAP_SHARED;

		kfree(map);
		if (!staged)
			return -EPROTO;
		/* Check the original application's request independently. A
		 * shared read-only map must not gain write access via mprotect.
		 */
		if ((!shared && (flags & MAP_TYPE) != MAP_PRIVATE) ||
		    (flags & MAP_HUGETLB) || (shared && (args[2] & PROT_EXEC)) ||
		    !!(staged->f_mode & FMODE_WRITE) != (shared && (args[2] & PROT_WRITE))) {
			fput(staged);
			return -ENODEV;
		}
		if (noexec && (args[2] & PROT_EXEC)) {
			fput(staged);
			return -EPERM;
		}
		result = vm_mmap(staged, args[0], args[1], args[2], flags, args[5]);
		fput(staged);
		if (!IS_ERR_VALUE(result))
			atomic_inc(&nr_host_backed_mmaps);
		return result;
	}
	if (staged)
		fput(staged);
	map->session = b->session;
	map->token = resp.result;
	map->noexec = noexec;
	kref_get(&map->session->refs);
	atomic_inc(&nr_guest_maps);
	atomic_inc(&nr_active_maps);
	if ((flags & MAP_TYPE) != MAP_PRIVATE || flags & MAP_HUGETLB ||
	    (map->noexec && (args[2] & PROT_EXEC))) {
		result = map->noexec && (args[2] & PROT_EXEC) ? -EPERM : -ENODEV;
		drop_mapping(map);
		return result;
	}
	file = alloc_mapping_file(map);
	if (IS_ERR(file)) {
		drop_mapping(map);
		return PTR_ERR(file);
	}
	result = vm_mmap(file, args[0], args[1], args[2], flags, args[5]);
	fput(file);
	return result;
}
#endif
