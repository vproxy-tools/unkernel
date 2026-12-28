// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/anon_inodes.h>
#include <linux/binfmts.h>
#include <linux/capability.h>
#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/eventfd.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs_context.h>
#include <linux/fs_struct.h>
#include <linux/ftrace.h>
#include <linux/futex.h>
#include <linux/hashtable.h>
#include <linux/if.h>
#include <uapi/linux/if_tun.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/kref.h>
#include <linux/magic.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/pagemap.h>
#include <linux/personality.h>
#include <linux/pid_namespace.h>
#include <linux/poll.h>
#include <linux/prctl.h>
#include <linux/proc_fs.h>
#include <linux/pseudo_fs.h>
#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/splice.h>
#include <linux/static_call.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/utsname.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <uapi/linux/close_range.h>
#include <uapi/linux/eventpoll.h>
#include <uapi/linux/fs.h>
#include <uapi/linux/memfd.h>
#include <uapi/linux/openat2.h>
#include <uapi/linux/route.h>
#include <uapi/linux/sched.h>
#include <uapi/linux/sockios.h>
#include <uapi/linux/vm_sockets.h>
#include <asm/stat.h>

#ifndef EXT4_IOC_RESIZE_FS
#define EXT4_IOC_RESIZE_FS _IOW('f', 16, __u64)
#endif
#include <asm/syscall.h>
#include <asm/termios.h>
#include <trace/events/sched.h>
#include "uk_native.h"
#include "uk_native_kernel.h"

#ifdef CONFIG_X86_64
#include <asm/ibt.h>
#include <asm/prctl.h>
#define APP_ARCH UKN_X86_64
#define WRAPPER "__x64_"
#elif defined(CONFIG_ARM64)
#define APP_ARCH UKN_AARCH64
#define WRAPPER "__arm64_"
#else
#error Unsupported native syscall ABI
#endif

#include "image.h"

enum bind_state {
	BIND_RESERVED,
	BIND_ACTIVE,
	BIND_EXIT_PENDING,
};

enum req_state {
	UKN_REQ_IDLE,
	UKN_REQ_QUEUED,
	UKN_REQ_AWAITING,
	UKN_REQ_ANSWERED,
};

enum xfer_phase {
	XFER_NONE,
	XFER_PULLED,
	XFER_PUSHED,
};

/* Keep reply validation independent of the shared message header. */
struct message_progress {
	u32 done, limit;
	bool prepared;
	long last_length;
};

/* A descriptor is queued at most once. The reader takes a snapshot
 * before doing any user access, so task exit cannot invalidate a read.
 */
struct native_event {
	struct list_head link;
	struct ukn_request req;
};

struct ukn_pidns;
struct ukn_spawn_work;
struct binding;

struct ukn_reap_node {
	struct list_head link;
	u64 pns_id;
	pid_t outer_pid;
	struct ukn_pidns *owner_pns;
	struct binding *owner_binding;
};

/* One host thread per slot. The task pointer and the thread group's PID
 * object remain stable. Remove this binding before the task can be freed,
 * and use a fresh RCU node even when reusing the slot immediately.
 */
struct binding {
	struct rcu_head rcu;
	struct session *session;
	struct ukn_pidns *pidns;
	struct ukn_spawn_work *spawn_work;
	struct file *image;
	struct runtime_files *runtime;
	struct task_struct *thread;
	struct pid *tgid;
	struct hlist_node node;
	u64 task, family, process_id;
	u32 slot, generation;
	struct list_head member;
	refcount_t refs;
	enum bind_state state;
	struct native_event start, request, cancel, exit;
	u64 call_id;
	struct ukn_slot *data;
	struct page *fault;
	u32 pushed_len;
	u8 pull_mask, push_mask;
	enum req_state req_state;
	enum xfer_phase xfer_phase;
	bool req_ordinary, transferring, consumed;
	wait_queue_head_t replied;
	struct ukn_response answer;
	struct message_progress messages;
	struct staged_exec *stage;
	struct file *resolved_exec;
	struct file *staged_mmap;
	u32 exec_total, exec_sent;
	bool image_matched, emu_waiter, retiring, stopping, activated, is_takeover;
	bool in_host_exec;
	unsigned long vfork_exec_addr, vfork_exec_len;
	s8 ring_slot;
	u32 poll_ns;
	pid_t reap_outer_pid;
	struct ukn_reap_node reap_node;
	/* Private to the parent and its synchronous fork tracepoint. */
	struct binding *child;
	const struct cred *clone_orig_cred;
	unsigned int inherited_fds;
};

/* Allocate before asking the guest for a token. The file release callback
 * transfers this allocation to the reader, even when vm_mmap failed.
 */
struct guest_mapping {
	struct session *session;
	u64 token;
	bool noexec;
	struct page **ring;
	unsigned int ring_pages, pinned_pages;
	unsigned long first_pgoff;
	bool linear, umem, user_producer;
	struct native_event event;
};

union private_frame {
	struct ukn_slot slot;
	struct rcu_head rcu;
};

struct ukn_pidns {
	struct kref refs;
	struct session *session;
	u64 pns_id;
	u64 guest_pidns_id;
	struct pid_namespace *ns;
	struct file *pidns_file;
	struct pid *init_tgid;
	struct pid *anchor_tgid;
	pid_t anchor_outer_pid;
	u32 active_tasks;
	bool has_anchor;
	bool init_is_native;
	bool takeover_in_flight;
	bool dying;
	struct work_struct teardown_work;
	struct ukn_reap_node anchor_reap;
};

struct ukn_spawn_work {
	struct list_head link;
	struct completion done;
	struct completion exec_done;
	struct session *session;
	struct binding *binding;
	struct ukn_pidns *pns;
	struct file *exe_file;
	char *strings;
	u64 work_id;
	u64 guest_pidns_id;
	u64 blocked, ignored;
	u32 slot, generation, streams, target_pid;
	u32 argc, envc, bytes;
	u32 op, flags;
	bool binding_attached;
	bool exec_ok;
	int result;
};

struct ukn_root {
	struct kref refs;
	atomic_t tasks;
	u32 task_limit;
	struct session *root_session;
	struct pid *owner_tgid;
	struct pid_namespace *owner_ns;
	struct file *owner_pidns_file;
	struct path owner_root;
	bool has_owner_root;
	struct file *pid1_image;
	struct file *kwbox_image;
	spinlock_t spawn_lock;
	struct list_head spawn_queue;
	struct list_head reap_queue;
	struct list_head sessions;
	wait_queue_head_t spawn_wq;
	struct xarray active_works;
	struct ukn_spawn_work *current_work;
	struct task_struct *fork_parent;
	const struct cred *fork_orig_cred;
	struct binding *fork_binding;
	struct ukn_pidns *fork_pns;
	struct ukn_spawn_work *fork_work;
	struct pid *pending_anchor_tgid;
	bool stopped;
};

static void free_pidns(struct kref *refs);
static void release_binding(struct binding *b);

static void free_root(struct kref *refs)
{
	struct ukn_root *r = container_of(refs, struct ukn_root, refs);
	struct ukn_reap_node *rn, *tmp;

	list_for_each_entry_safe(rn, tmp, &r->reap_queue, link) {
		list_del_init(&rn->link);
		if (rn->owner_pns)
			kref_put(&rn->owner_pns->refs, free_pidns);
		if (rn->owner_binding)
			release_binding(rn->owner_binding);
	}
	if (r->pending_anchor_tgid)
		put_pid(r->pending_anchor_tgid);
	if (r->pid1_image)
		fput(r->pid1_image);
	if (r->kwbox_image)
		fput(r->kwbox_image);
	if (r->has_owner_root)
		path_put(&r->owner_root);
	if (r->owner_pidns_file)
		fput(r->owner_pidns_file);
	if (r->owner_tgid)
		put_pid(r->owner_tgid);
	xa_destroy(&r->active_works);
	kfree(r);
}

static struct ukn_root *alloc_root(u32 limit)
{
	struct ukn_root *r;
	struct file *own_ns;

	own_ns = filp_open("/proc/self/ns/pid", O_RDONLY | O_CLOEXEC, 0);
	if (IS_ERR(own_ns))
		return ERR_CAST(own_ns);
	if (file_inode(own_ns)->i_sb->s_magic != NSFS_MAGIC) {
		fput(own_ns);
		return ERR_PTR(-EINVAL);
	}
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r) {
		fput(own_ns);
		return ERR_PTR(-ENOMEM);
	}
	kref_init(&r->refs);
	r->task_limit = limit;
	r->owner_tgid = get_pid(task_tgid(current));
	r->owner_ns = ns_of_pid(r->owner_tgid);
	r->owner_pidns_file = own_ns;
	get_fs_root(current->fs, &r->owner_root);
	r->has_owner_root = true;
	spin_lock_init(&r->spawn_lock);
	INIT_LIST_HEAD(&r->spawn_queue);
	INIT_LIST_HEAD(&r->reap_queue);
	INIT_LIST_HEAD(&r->sessions);
	init_waitqueue_head(&r->spawn_wq);
	xa_init(&r->active_works);
	return r;
}

static bool quota_take(struct ukn_root *r)
{
	int cur = atomic_read(&r->tasks);

	while (cur < (int)r->task_limit) {
		if (atomic_try_cmpxchg(&r->tasks, &cur, cur + 1))
			return true;
	}
	return false;
}

static void quota_put(struct ukn_root *r)
{
	atomic_dec(&r->tasks);
}

/* Published once and pinned until the last session reference is gone. */
struct native_lib {
	struct native_lib *next;
	struct path dir; /* Empty for an excluded host path. */
	char *target;
};

/* Task records and their event nodes are allocated on demand. */
struct session {
	struct kref refs;
	struct rcu_head rcu;
	struct pid *owner;
	struct hlist_node owner_node;
	struct ukn_root *root;
	struct list_head root_link;
	bool is_root;
	struct path rootfs_path;
	struct native_lib *libraries;
	bool has_rootfs, rootfs_ro;
	u32 task_limit, queue_limit;
	atomic64_t private_bytes, peak_private_bytes;
	union private_frame *cache[8];
	unsigned int cached;
	u32 fail_alloc;
	spinlock_t lock;
	spinlock_t pidns_lock;
	struct xarray pidns_table;
	u32 pidns_count;
	struct xarray bound;
	struct xarray staged_memfds;
	struct list_head members;
	u32 member_count;
	bool stopped, paused;
	wait_queue_head_t readable, space, vcpu_wq;
	struct mutex reader;
	struct mutex signal_lock;
	struct list_head ordinary, control;
	u32 queued, controls;
	bool last_ordinary;
	struct ukn_request peek;
	/* Stage 2: Arena shared lock-free ring */
	spinlock_t ring_sq_lock;
	atomic_t ring_inflight;
	bool ring_enabled;
	struct page **ring_pages;
	unsigned long ring_nr_pages;
	void *ring_kaddr;
	struct ukn_ring_ctrl *ring_ctrl;
	struct ukn_slot *ring_slots;
	struct binding *ring_slot_owner[UKN_RING_SLOTS];
	struct page *irq_page;
	void *irq_kaddr;
	u32 *irq_word;
	u32 irq_mask;
	struct work_struct ring_free_work;
};

static DEFINE_HASHTABLE(bindings, 10);
static DEFINE_HASHTABLE(owners, 6);
static DEFINE_SPINLOCK(bind_lock);

static unsigned int ukn_uid;
module_param_named(uid, ukn_uid, uint, 0444);
MODULE_PARM_DESC(uid, "Owner UID of /proc/unkernel (default 0)");

static unsigned int ukn_gid;
module_param_named(gid, ukn_gid, uint, 0444);
MODULE_PARM_DESC(gid, "Owner GID of /proc/unkernel (default 0)");

static unsigned int ukn_mode = 0600;
module_param_named(mode, ukn_mode, uint, 0444);
MODULE_PARM_DESC(mode, "Permissions of /proc/unkernel (default 0600, rw bits only)");

static unsigned int ukn_poll_ns = 50000;
module_param_named(poll_ns, ukn_poll_ns, uint, 0644);
MODULE_PARM_DESC(poll_ns, "Max adaptive halt_poll spin in ns for ring wait (default 50000, 0 disables)");
static atomic64_t next_id = ATOMIC64_INIT(0);

static int get_count(char *buf, const struct kernel_param *param)
{
	return sysfs_emit(buf, "%d\n", atomic_read((atomic_t *)param->arg));
}

static const struct kernel_param_ops counter_ops = { .get = get_count };
#define COUNTER(name) \
	static atomic_t nr_##name = ATOMIC_INIT(0); \
	module_param_cb(name, &counter_ops, &nr_##name, 0444)

COUNTER(sessions);
COUNTER(bindings);
COUNTER(streams);
COUNTER(pending_requests);
COUNTER(thread_creates);
COUNTER(thread_reports);
COUNTER(thread_failures);
COUNTER(cancellations);
COUNTER(runtime_opens);
COUNTER(runtime_closes);
COUNTER(guest_installs);
COUNTER(guest_closes);
COUNTER(guest_maps);
COUNTER(host_backed_mmaps);
COUNTER(guest_faults);
COUNTER(guest_drops);
COUNTER(active_maps);
COUNTER(reexecs);
COUNTER(reexec_failures);
COUNTER(reexec_emu);
COUNTER(emu_waits);
COUNTER(guest_signals);
COUNTER(active_windows);
COUNTER(queued_requests);
COUNTER(queued_controls);
COUNTER(waiting_space);
COUNTER(awaiting_replies);
COUNTER(pidns_active);
COUNTER(pidns_created);
COUNTER(pidns_reclaimed);
COUNTER(pid1_takeovers);
COUNTER(set_tid_retries);
COUNTER(set_tid_collisions);

static int get_total(char *buf, const struct kernel_param *param)
{
	return sysfs_emit(buf, "%lld\n", atomic64_read((atomic64_t *)param->arg));
}

static const struct kernel_param_ops total_ops = { .get = get_total };
#define TOTAL(name) \
	static atomic64_t nr_##name = ATOMIC64_INIT(0); \
	module_param_cb(name, &total_ops, &nr_##name, 0444)

TOTAL(pool_bytes);
TOTAL(private_bytes);
TOTAL(cached_bytes);
TOTAL(prepared_calls);
TOTAL(peak_private_bytes);
TOTAL(transfer_bytes);
TOTAL(transfers);
TOTAL(longest_transfer_ns);

static void free_mapping(struct guest_mapping *map)
{
	atomic_dec(&nr_active_maps);
	kfree(map);
}

/* Duplicates share their open description, but each published descriptor
 * has a distinct identity. A pending RPC pins that identity across close
 * and dup2, including replacement by another alias of the same file.
 */
struct runtime_fd {
	refcount_t refs;
	struct file *file;
};

static void put_runtime_fd(struct runtime_fd *entry)
{
	if (entry && refcount_dec_and_test(&entry->refs)) {
		fput(entry->file);
		kfree(entry);
	}
}

/* CLONE_FILES shares this table. Fork copies its entries while retaining
 * a reference per descriptor until close or the last exit.
 */
struct runtime_files {
	refcount_t refs;
	struct xarray files;
	/* Serializes FD reservations and committing a placeholder replacement. */
	struct mutex fd_lock;
	struct xarray replacing;
	wait_queue_head_t published;
	bool copying;
};

static struct runtime_files *new_runtime(void)
{
	struct runtime_files *rt = kzalloc(sizeof(*rt), GFP_KERNEL);

	if (!rt)
		return NULL;
	refcount_set(&rt->refs, 1);
	xa_init(&rt->files);
	xa_init(&rt->replacing);
	mutex_init(&rt->fd_lock);
	init_waitqueue_head(&rt->published);
	return rt;
}

static void put_runtime(struct runtime_files *rt, bool published)
{
	struct runtime_fd *entry;
	unsigned long fd;

	if (!rt || !refcount_dec_and_test(&rt->refs))
		return;
	xa_for_each(&rt->files, fd, entry) {
		if (published)
			atomic_inc(&nr_runtime_closes);
		put_runtime_fd(entry);
	}
	xa_destroy(&rt->files);
	xa_destroy(&rt->replacing);
	kfree(rt);
}

/* The guest serializes table mutations with fork. Also prevent the host
 * table from changing between its registry snapshot and copy_files().
 * A tracepoint cannot take a sleeping lock, so it only clears the flag.
 */
static bool fd_copy_in_progress(struct runtime_files *rt)
{
	/* Pair with finish_fd_copy() before resuming table changes. */
	return smp_load_acquire(&rt->copying);
}

static void lock_fd_changes(struct runtime_files *rt)
{
	for (;;) {
		mutex_lock(&rt->fd_lock);
		if (!fd_copy_in_progress(rt))
			return;
		mutex_unlock(&rt->fd_lock);
		wait_event(rt->published, !fd_copy_in_progress(rt));
	}
}

static void finish_fd_copy(struct runtime_files *rt)
{
	/* Complete the host FD snapshot before allowing another mutation. */
	smp_store_release(&rt->copying, false);
	wake_up_all(&rt->published);
}

static struct workqueue_struct *ring_wq;
static void ring_free_work_fn(struct work_struct *work);
static void stop_session_pidns(struct session *s);
static void cancel_session_spawn_works(struct session *s, bool stopping_root);
static void pidns_put_task_locked(struct ukn_pidns *pns);
static void pidns_put_task(struct ukn_pidns *pns);
static bool root_enqueue_reap(struct ukn_root *root, struct ukn_reap_node *node);
static bool pidns_is_valid_target(struct ukn_root *root, struct ukn_pidns *pns);
static atomic_t nr_active_spawns;

static void free_session(struct kref *refs)
{
	struct session *s = container_of(refs, struct session, refs);
	unsigned int i;

	atomic64_sub(s->cached * sizeof(struct ukn_slot), &nr_cached_bytes);
	for (i = 0; i < s->cached; i++)
		kvfree_rcu(s->cache[i], rcu);
	if (s->root) {
		unsigned long flags;

		spin_lock_irqsave(&s->root->spawn_lock, flags);
		list_del_init(&s->root_link);
		if (s->root->root_session == s)
			s->root->root_session = NULL;
		spin_unlock_irqrestore(&s->root->spawn_lock, flags);
		kref_put(&s->root->refs, free_root);
	}
	xa_destroy(&s->pidns_table);
	xa_destroy(&s->bound);
	{
		struct file *mf;
		unsigned long midx;

		xa_for_each(&s->staged_memfds, midx, mf)
			fput(mf);
		xa_destroy(&s->staged_memfds);
	}
	while (s->libraries) {
		struct native_lib *lib = s->libraries;

		s->libraries = lib->next;
		if (lib->dir.dentry)
			path_put(&lib->dir);
		kfree(lib->target);
		kfree(lib);
	}
	if (s->has_rootfs)
		path_put(&s->rootfs_path);
	put_pid(s->owner);
	if (s->ring_kaddr || s->irq_kaddr) {
		queue_work(ring_wq, &s->ring_free_work);
		return;
	}
	atomic_dec(&nr_sessions);
	/* The last reference can be dropped by sched_process_exit. */
	kvfree_rcu(s, rcu);
}

static struct binding *lookup(struct task_struct *thread)
{
	struct binding *b;

	hash_for_each_possible_rcu(bindings, b, node, (unsigned long)thread)
		if (b->thread == thread)
			return b;
	return NULL;
}

static bool read_call(unsigned int nr);
static bool write_call(unsigned int nr);
static bool is_clone_call(u32 nr);
static bool is_open_call(u32 nr);
static bool is_accept_call(u32 nr);
static bool message_call(u32 nr);
static bool pair_call(u32 nr);
static bool exec_call(u32 nr);

#include "guest_transport.h"

/* A forwarded signal comes from outside the native PID domain. Using
 * SI_USER with kill_pid_info retains the normal permission and LSM checks
 * and process-wide delivery. SEND_SIG_NOINFO would fill in the runtime
 * thread group's PID.
 */
#ifdef CONFIG_HAVE_STATIC_CALL_INLINE
DEFINE_STATIC_CALL_NULL(ukn_kill_pid_info, kill_pid_info);
#define deliver_guest_signal static_call(ukn_kill_pid_info)
#else
static typeof(&kill_pid_info) deliver_guest_signal __ro_after_init;
#endif

/* Unified signal ioctl: flags == 0 targets a process by stable process_id;
 * UKN_SIGNAL_FORCE requires SIGKILL and targets any active binding or waiter.
 */
static int signal_task(struct session *s, const struct ukn_signal *request)
{
	struct pid *tgid = NULL;
	struct binding *b;
	int err;

	if ((request->flags & ~UKN_SIGNAL_FORCE) || request->reserved ||
	    !valid_signal(request->sig))
		return -EINVAL;
	if (request->flags & UKN_SIGNAL_FORCE) {
		if (request->sig != SIGKILL)
			return -EINVAL;
		spin_lock(&s->lock);
		err = s->stopped ? -ESHUTDOWN : -ESRCH;
		list_for_each_entry(b, &s->members, member) {
			if (!s->stopped && b->state == BIND_ACTIVE &&
			    (b->task == request->task || b->process_id == request->task)) {
				tgid = get_pid(b->tgid);
				break;
			}
		}
		spin_unlock(&s->lock);
		if (!tgid)
			return err;
		err = kill_pid(tgid, SIGKILL, 1);
		put_pid(tgid);
		return err;
	}

	mutex_lock(&s->signal_lock);
	spin_lock(&s->lock);
	err = s->stopped ? -ESHUTDOWN : -ESRCH;
	list_for_each_entry(b, &s->members, member) {
		if (s->stopped || b->state != BIND_ACTIVE || b->process_id != request->task)
			continue;
		if (!b->retiring && !b->emu_waiter)
			tgid = get_pid(b->tgid);
		break;
	}
	spin_unlock(&s->lock);
	if (tgid) {
		struct kernel_siginfo info;

		clear_siginfo(&info);
		info.si_signo = request->sig;
		info.si_code = SI_USER;
		info.si_pid = request->sender_pid;
		info.si_uid = from_kuid_munged(current_user_ns(), current_uid());
		err = deliver_guest_signal(request->sig, &info, tgid);
		put_pid(tgid);
		/* Signal zero only checks existence and sender permission. */
		if (!err && request->sig)
			atomic_inc(&nr_guest_signals);
	}
	mutex_unlock(&s->signal_lock);
	return err;
}

static int stream_release(struct inode *inode, struct file *file)
{
	struct session *s = file->private_data;

	atomic_dec(&nr_streams);
	kref_put(&s->refs, free_session);
	return 0;
}

static const struct file_operations stream_fops = {
	.owner = THIS_MODULE,
	.release = stream_release,
};

static bool is_placeholder(struct session *s, struct file *file)
{
	return file && file->f_op == &stream_fops && file->private_data == s;
}

static struct file *new_placeholder(struct session *s)
{
	struct file *file;

	kref_get(&s->refs);
	file = anon_inode_getfile("[unkernel-stdio]", &stream_fops, s, O_RDWR);
	if (IS_ERR(file))
		kref_put(&s->refs, free_session);
	else
		atomic_inc(&nr_streams);
	return file;
}

static int install_placeholder(struct session *s, unsigned int flags)
{
	struct file *file;
	int fd;

	file = new_placeholder(s);
	if (IS_ERR(file))
		return PTR_ERR(file);
	fd = get_unused_fd_flags(flags);
	if (fd < 0)
		fput(file);
	else
		fd_install(fd, file);
	return fd;
}

/* The launcher closed 0..2. Allocate in order, then drop any gaps in
 * the guest table. No RPC or general descriptor allocation before exec.
 */
static int install_streams(struct binding *b, u32 streams)
{
	struct session *s = b->session;
	int i, fd;

	for (i = 0; i < 3; i++) {
		fd = install_placeholder(s, 0);
		if (fd < 0)
			goto fail;
		if (fd != i) {
			close_fd(fd);
			fd = -EBUSY;
			goto fail;
		}
	}
	for (i = 0; i < 3; i++)
		if (!(streams & UKN_STREAM(i)))
			close_fd(i);
	return 0;
fail:
	while (i)
		close_fd(--i);
	return fd;
}

static void unbind(struct binding *b, int status, bool group_exit)
{
	struct session *s = b->session;
	struct ukn_pidns *pns;
	struct ukn_spawn_work *w;
	pid_t reap_pid;

	spin_lock(&bind_lock);
	spin_lock(&s->lock);
	hash_del_rcu(&b->node);
	pns = b->pidns;
	b->pidns = NULL;
	if (pns) {
		spin_lock(&s->pidns_lock);
		if (b->is_takeover) {
			pns->takeover_in_flight = false;
			b->is_takeover = false;
		}
		pidns_put_task_locked(pns);
		spin_unlock(&s->pidns_lock);
	}
	w = xchg(&b->spawn_work, NULL);
	reap_pid = b->reap_outer_pid;
	b->reap_outer_pid = 0;
	/* A non-leader exec retires the original leader but keeps its TGID.
	 * Do not ask the spawner to wait on a still-running process.
	 */
	if (reap_pid > 0 && !group_exit) {
		struct binding *peer;

		list_for_each_entry(peer, &s->members, member) {
			if (peer != b && peer->tgid == b->tgid && peer->state == BIND_ACTIVE) {
				peer->reap_outer_pid = reap_pid;
				reap_pid = 0;
				break;
			}
		}
	}
	if (b->state == BIND_ACTIVE && !s->stopped) {
		/* Keep the embedded notifications and index through EXIT read. */
		WRITE_ONCE(b->state, BIND_EXIT_PENDING);
		refcount_inc(&b->refs);
		publish_locked(b, UKN_EXIT, group_exit ? UKN_EXIT_GROUP : 0, status,
			       0, 0, 0, 0);
	} else {
		WRITE_ONCE(b->state, BIND_EXIT_PENDING);
		release_index(b);
	}
	spin_unlock(&s->lock);
	spin_unlock(&bind_lock);
	wake_up_all(&s->readable);
	if (w) {
		w->exec_ok = false;
		complete(&w->exec_done);
	}
	if (reap_pid > 0 && s->root) {
		b->reap_node.outer_pid = reap_pid;
		b->reap_node.pns_id = 0;
		b->reap_node.owner_pns = NULL;
		b->reap_node.owner_binding = b;
		refcount_inc(&b->refs);
		if (!root_enqueue_reap(s->root, &b->reap_node))
			release_binding(b);
	}
	if (pns)
		kref_put(&pns->refs, free_pidns);
	if (b->resolved_exec) {
		fput(b->resolved_exec);
		b->resolved_exec = NULL;
	}
	if (b->staged_mmap) {
		fput(b->staged_mmap);
		b->staged_mmap = NULL;
	}
	ukn_unpin_image(&b->image);
	put_runtime(b->runtime, true);
	put_pid(b->tgid);
	release_binding(b);
	atomic_dec(&nr_bindings);
	kref_put(&s->refs, free_session);
	module_put(THIS_MODULE);
}

static struct binding *new_binding(struct session *s, u32 slot, u32 generation)
{
	struct binding *b = kzalloc(sizeof(*b), GFP_KERNEL);

	if (!b)
		return NULL;
	if (xa_reserve(&s->bound, slot, GFP_KERNEL)) {
		kfree(b);
		return NULL;
	}
	refcount_set(&b->refs, 1);
	INIT_LIST_HEAD(&b->start.link);
	INIT_LIST_HEAD(&b->request.link);
	INIT_LIST_HEAD(&b->cancel.link);
	INIT_LIST_HEAD(&b->exit.link);
	INIT_LIST_HEAD(&b->reap_node.link);
	init_waitqueue_head(&b->replied);
	b->session = s;
	b->generation = generation;
	b->slot = slot;
	b->state = BIND_RESERVED;
	return b;
}

/* bind_lock followed by the session lock. */
static void attach_binding(struct binding *b, struct task_struct *task)
{
	struct session *s = b->session;

	__module_get(THIS_MODULE);
	kref_get(&s->refs);
	b->thread = task;
	b->tgid = get_pid(task_tgid(task));
	b->task = atomic64_inc_return(&next_id);
	if (!b->family)
		b->family = b->task;
	if (!b->process_id)
		b->process_id = b->task;
	hash_add_rcu(bindings, &b->node, (unsigned long)task);
	atomic_inc(&nr_bindings);
}

static struct file *guest_file(struct binding *b, unsigned int fd);

static int bind_launcher(struct session *s, const struct ukn_bind *bind)
{
	struct task_struct *owner;
	struct runtime_files *rt;
	struct file *image = NULL;
	struct binding *b;
	int err = -EBUSY;

	if (bind->slot >= s->task_limit)
		return -EAGAIN;
	if (!bind->generation || (bind->streams & ~UKN_STREAMS_MASK) || bind->image_fd < 0)
		return -EINVAL;
	if (!task_no_new_privs(current) || !thread_group_leader(current) ||
	    !thread_group_empty(current) || task_tgid(current) == s->owner ||
	    task_session(current) != task_tgid(current))
		return -EPERM;
	if (READ_ONCE(s->stopped))
		return -ESHUTDOWN;
	rcu_read_lock();
	if (lookup(current))
		err = -EBUSY;
	else
		err = 0;
	rcu_read_unlock();
	if (err)
		return err;

	err = ukn_pin_image(&image, bind->image_fd, true);
	if (err)
		return err;
	rt = new_runtime();
	if (!rt) {
		ukn_unpin_image(&image);
		return -ENOMEM;
	}
	b = new_binding(s, bind->slot, bind->generation);
	if (!b) {
		put_runtime(rt, false);
		ukn_unpin_image(&image);
		return -ENOMEM;
	}
	err = -EBUSY;
	rcu_read_lock();
	spin_lock(&bind_lock);
	spin_lock(&s->lock);
	owner = pid_task(s->owner, PIDTYPE_TGID);
	if (!owner || !atomic_read(&owner->signal->live) || s->stopped) {
		err = -ESHUTDOWN;
	} else if (!lookup(current)) {
		err = reserve_binding(b);
		if (!err) {
			b->image = image;
			b->runtime = rt;
			image = NULL;
			rt = NULL;
			attach_binding(b, current);
		}
	}
	spin_unlock(&s->lock);
	spin_unlock(&bind_lock);
	rcu_read_unlock();
	if (err) {
		xa_release(&s->bound, b->slot);
		put_runtime(rt, false);
		ukn_unpin_image(&image);
		kfree(b);
		return err;
	}
	err = install_streams(b, bind->streams);
	if (err)
		unbind(b, 0, false);
	return err;
}

static void on_exec(void *data, struct task_struct *task, pid_t old_pid,
		    struct linux_binprm *bprm)
{
	struct binding *b;

	rcu_read_lock();
	b = lookup(task);
	if (b && b->state == BIND_ACTIVE && b->image) {
		/* A replacement keeps the task ID and does not enqueue EXEC. */
		b->image_matched = bprm->file && path_equal(&bprm->file->f_path,
							    &b->image->f_path);
	} else if (b && b->state == BIND_RESERVED) {
		struct session *s = b->session;
		struct ukn_spawn_work *w;
		struct pid *old_anchor = NULL;

		ukn_unpin_image(&b->image);
		spin_lock(&s->lock);
		if (b->is_takeover && b->pidns) {
			struct ukn_pidns *pns = b->pidns;

			spin_lock(&s->pidns_lock);
			pns->has_anchor = false;
			pns->init_is_native = true;
			pns->takeover_in_flight = false;
			old_anchor = pns->anchor_tgid;
			pns->anchor_tgid = NULL;
			spin_unlock(&s->pidns_lock);
			b->is_takeover = false;
			atomic_inc(&nr_pid1_takeovers);
		}
		w = xchg(&b->spawn_work, NULL);
		WRITE_ONCE(b->state, BIND_ACTIVE);
		publish_locked(b, UKN_EXEC, 0, 0, 0, 0, 0, 0);
		spin_unlock(&s->lock);
		if (old_anchor)
			put_pid(old_anchor);
		if (w) {
			w->exec_ok = true;
			complete(&w->exec_done);
		}
		wake_up_all(&s->readable);
	}
	rcu_read_unlock();
}

static void restore_child_creds(struct task_struct *task, const struct cred *orig)
{
	const struct cred *old_real = rcu_dereference_protected(task->real_cred, 1);
	const struct cred *old_eff = rcu_dereference_protected(task->cred, 1);

	rcu_assign_pointer(task->real_cred, get_cred(orig));
	rcu_assign_pointer(task->cred, get_cred(orig));
	put_cred(old_real);
	put_cred(old_eff);
}

/* kernel_clone has assigned the child's PID but has not woken it. All
 * allocation and slot reservation was done in the parent's syscall.
 */
static void on_fork(void *data, struct task_struct *parent, struct task_struct *task)
{
	struct binding *b;

	rcu_read_lock();
	b = lookup(parent);
	if (b && b->child) {
		struct binding *child = b->child;
		struct session *s = b->session;
		const struct cred *orig = b->clone_orig_cred;
		bool stopped;

		b->child = NULL;
		b->clone_orig_cred = NULL;
		if (orig)
			restore_child_creds(task, orig);
		child->family = b->family;
		if (b->pidns) {
			kref_get(&b->pidns->refs);
			child->pidns = b->pidns;
		}
		if (child->runtime) {
			/* Process clone: independent FD table and fresh process_id. */
			atomic_add(child->inherited_fds, &nr_runtime_opens);
			finish_fd_copy(b->runtime);
		} else {
			/* Thread clone: share runtime FD table and process_id. */
			child->process_id = b->process_id;
			child->runtime = b->runtime;
			refcount_inc(&child->runtime->refs);
		}
		spin_lock(&bind_lock);
		spin_lock(&s->lock);
		WRITE_ONCE(child->state, BIND_ACTIVE);
		attach_binding(child, task);
		stopped = s->stopped;
		publish_locked(child, UKN_CREATE_TASK, 0, task_pid_vnr(task), 0, 0, 0, 0);
		atomic_inc(&nr_thread_creates);
		spin_unlock(&s->lock);
		spin_unlock(&bind_lock);
		/* stop_session may have seen the reservation before it had
		 * a PID. This task has not yet run user code.
		 */
		if (stopped)
			send_sig(SIGKILL, task, 1);
		wake_up_all(&s->readable);
	} else if (!b && atomic_read(&nr_active_spawns)) {
		struct pid *owner = task_tgid(parent);
		struct session *s;
		struct ukn_root *root = NULL;
		const struct cred *orig = NULL;
		struct binding *child = NULL;
		struct ukn_pidns *pns = NULL;
		struct ukn_spawn_work *w = NULL;
		unsigned long flags;

		spin_lock(&bind_lock);
		hash_for_each_possible(owners, s, owner_node, (unsigned long)owner) {
			if (s->is_root && s->owner == owner && s->root) {
				root = s->root;
				break;
			}
		}
		spin_unlock(&bind_lock);
		if (root) {
			spin_lock_irqsave(&root->spawn_lock, flags);
			if (root->fork_parent == parent) {
				orig = root->fork_orig_cred;
				child = root->fork_binding;
				pns = root->fork_pns;
				w = root->fork_work;
				root->fork_parent = NULL;
				root->fork_orig_cred = NULL;
				root->fork_binding = NULL;
				root->fork_pns = NULL;
				root->fork_work = NULL;
			}
			spin_unlock_irqrestore(&root->spawn_lock, flags);
		}
		if (orig)
			restore_child_creds(task, orig);
		if (child && pns && w) {
			struct session *ts = child->session;
			bool stopped;

			kref_get(&pns->refs);
			child->pidns = pns;
			child->spawn_work = w;
			child->reap_outer_pid = pid_vnr(task_tgid(task));
			spin_lock(&bind_lock);
			spin_lock(&ts->lock);
			attach_binding(child, task);
			w->binding_attached = true;
			stopped = ts->stopped || READ_ONCE(root->stopped);
			spin_unlock(&ts->lock);
			spin_unlock(&bind_lock);
			if (stopped)
				send_sig(SIGKILL, task, 1);
		}
	}
	rcu_read_unlock();
}

static void on_exit(void *data, struct task_struct *task, bool last)
{
	struct binding *b;

	rcu_read_lock();
	b = lookup(task);
	if (b) {
		int status = task->exit_code;
		unsigned long flags;
		bool group_exit;

		spin_lock_irqsave(&task->sighand->siglock, flags);
		group_exit = task->signal->flags & SIGNAL_GROUP_EXIT;
		if (group_exit)
			status = task->signal->group_exit_code;
		else if (last)
			status = task->group_leader->exit_code;
		spin_unlock_irqrestore(&task->sighand->siglock, flags);
		unbind(b, status, last || group_exit);
	}
	rcu_read_unlock();

	/* Do not rely on release: a dead Runtime may have left inherited
	 * FDs or mappings. Collect matching sessions outside bind_lock so
	 * stop_session() can safely tear down descendant sessions and pidns.
	 */
	if (last) {
		struct pid *owner = task_tgid(task);
		struct session *s;

		for (;;) {
			struct session *target = NULL;

			spin_lock(&bind_lock);
			hash_for_each_possible(owners, s, owner_node, (unsigned long)owner) {
				if (s->owner == owner && !READ_ONCE(s->stopped) &&
				    kref_get_unless_zero(&s->refs)) {
					target = s;
					break;
				}
			}
			spin_unlock(&bind_lock);
			if (!target)
				break;
			stop_session(target);
			kref_put(&target->refs, free_session);
		}
	}
}

static void on_exit_legacy(void *data, struct task_struct *task)
{
	on_exit(data, task, !atomic_read(&task->signal->live));
}

static ssize_t receive(struct file *file, char __user *buf, size_t len,
		       loff_t *pos)
{
	struct session *s = file->private_data;
	struct ukn_request req;
	ssize_t done = 0;
	int err;

	if (task_tgid(current) != s->owner)
		return -EPERM;
	if (len < sizeof(req))
		return -EINVAL;
	err = mutex_lock_interruptible(&s->reader);
	if (err)
		return err;
	while (len - done >= sizeof(req)) {
		if (!ready(s)) {
			if (done)
				break;
			if (file->f_flags & O_NONBLOCK) {
				err = -EAGAIN;
				break;
			}
			err = wait_event_interruptible(s->readable, ready(s));
			if (err)
				break;
		}
		spin_lock(&s->lock);
		if (s->stopped) {
			spin_unlock(&s->lock);
			break;
		}
		if (!peek_event(s)) {
			spin_unlock(&s->lock);
			continue;
		}
		req = s->peek;
		spin_unlock(&s->lock);
		if (copy_to_user(buf + done, &req, sizeof(req))) {
			err = -EFAULT;
			break;
		}
		spin_lock(&s->lock);
		if (!s->stopped)
			take_event(s);
		spin_unlock(&s->lock);
		done += sizeof(req);
	}
	mutex_unlock(&s->reader);
	return done ? done : err;
}

static bool is_clone_call(u32 nr)
{
#ifdef CONFIG_X86_64
	if (nr == __NR_fork || nr == __NR_vfork)
		return true;
#endif
	return nr == __NR_clone || nr == __NR_clone3;
}

static bool is_open_call(u32 nr)
{
#ifdef __NR_creat
	if (nr == __NR_creat)
		return true;
#endif
#ifdef __NR_open
	if (nr == __NR_open)
		return true;
#endif
	return nr == __NR_openat || nr == __NR_openat2;
}

static bool is_dup_call(u32 nr)
{
#ifdef __NR_dup2
	if (nr == __NR_dup2)
		return true;
#endif
	return nr == __NR_dup || nr == __NR_dup3;
}

static bool is_accept_call(u32 nr)
{
	return nr == __NR_accept || nr == __NR_accept4;
}

static bool message_call(u32 nr)
{
	return nr == __NR_sendmsg || nr == __NR_recvmsg ||
	       nr == __NR_sendmmsg || nr == __NR_recvmmsg;
}

static bool pair_call(u32 nr)
{
#ifdef __NR_pipe
	if (nr == __NR_pipe)
		return true;
#endif
	return nr == __NR_pipe2 || nr == __NR_socketpair;
}

static bool message_action(u32 action)
{
	return action == UKN_MSG_IN || action == UKN_MSG_OUT || action == UKN_PAIR_OUT;
}

static bool valid_pair_reply(const struct ukn_request *req, const struct ukn_response *resp)
{
	if (resp->len)
		return false;
	if (resp->action == UKN_RETURN)
		return !resp->arg && (resp->result < 0 ||
		       (req->type == UKN_HOST_RESULT && !req->result && !resp->result));
	if (resp->result || resp->arg)
		return false;
	if (req->type == UKN_SYSCALL)
		return resp->action == UKN_INSTALL_FD;
	return req->type == UKN_HOST_RESULT && req->result == 2 &&
	       resp->action == UKN_PAIR_OUT;
}

static bool valid_message_reply(const struct message_progress *progress,
				const struct ukn_request *req, const struct ukn_response *resp)
{
	if (resp->len)
		return false;
	if (resp->action == UKN_RETURN) {
		if (resp->arg)
			return false;
		if (resp->result < 0)
			return !progress->done;
		if (req->result < 0 && !progress->done)
			return false;
		if (req->nr == __NR_sendmmsg || req->nr == __NR_recvmmsg)
			return resp->result == progress->done;
		return progress->done == 1 && resp->result == progress->last_length;
	}
	return req->result >= 0 && !resp->result && resp->arg == progress->done &&
	       progress->done < progress->limit &&
	       resp->action == (progress->prepared ? UKN_MSG_OUT : UKN_MSG_IN);
}

static bool is_epoll_create(u32 nr)
{
#ifdef __NR_epoll_create
	if (nr == __NR_epoll_create)
		return true;
#endif
	return nr == __NR_epoll_create1;
}

static bool is_eventfd_call(u32 nr)
{
#ifdef __NR_eventfd
	if (nr == __NR_eventfd)
		return true;
#endif
	return nr == __NR_eventfd2;
}

enum wait_family {
	WAIT_NONE, WAIT_POLL, WAIT_SELECT, WAIT_EPOLL,
};

static enum wait_family wait_family(u32 nr)
{
	switch (nr) {
#ifdef __NR_poll
	case __NR_poll:
#endif
	case __NR_ppoll:
		return WAIT_POLL;
#ifdef __NR_select
	case __NR_select:
#endif
	case __NR_pselect6:
		return WAIT_SELECT;
#ifdef __NR_epoll_wait
	case __NR_epoll_wait:
#endif
	case __NR_epoll_pwait:
	case __NR_epoll_pwait2:
		return WAIT_EPOLL;
	default:
		return WAIT_NONE;
	}
}

static bool can_install(u32 nr)
{
	return is_open_call(nr) || is_dup_call(nr) || nr == __NR_fcntl ||
	       nr == __NR_socket || is_accept_call(nr) || is_epoll_create(nr) ||
	       is_eventfd_call(nr) || nr == __NR_pidfd_open ||
	       nr == __NR_memfd_create || nr == __NR_bpf || nr == __NR_ioctl;
}

static bool exec_call(u32 nr)
{
	return nr == __NR_execve || nr == __NR_execveat;
}

static bool valid_exec_reply(const struct binding *b, const struct ukn_response *resp)
{
	if (resp->len || resp->arg)
		return false;
	if (resp->action == UKN_RETURN)
		return resp->result < 0;
	if (!b->exec_total)
		return false;
	if (resp->action == UKN_EXEC_MORE)
		return b->exec_sent < b->exec_total && resp->result == b->exec_sent;
	if (resp->result || b->exec_sent != b->exec_total)
		return false;
	if (resp->action == UKN_CHECK_EMU)
		return !b->stage;
	return resp->action == UKN_CONTINUE_REPORT && b->stage;
}

/* Only terminal Linux wait statuses can complete the waiting process.
 * Exclude stop/continue reports and signals with nonfatal default action.
 */
static bool valid_wait_status(const struct ukn_response *resp)
{
	int sig = resp->result & 0x7f;

	if (resp->action != UKN_RETURN || resp->arg || resp->len ||
	    resp->result < 0 || resp->result > U16_MAX)
		return false;
	if (!sig)
		return !(resp->result & 0xff);
	return resp->result <= U8_MAX && valid_signal(sig) &&
	       !sig_kernel_ignore(sig) && !sig_kernel_stop(sig);
}

/* Invalid protocol transitions must leave the request outstanding. A
 * successful creation is irreversible: only acknowledge the observed TID.
 */
static bool valid_transition(const struct binding *b, const struct ukn_response *resp)
{
	const struct ukn_request *req = &b->request.req;
	bool pushed = b->xfer_phase == XFER_PUSHED;

	if (req->type == UKN_RESOLVE_EXEC)
		return false;
	if (req->type != UKN_FAULT && req->prepared &&
	    (resp->action != UKN_RETURN || resp->len > req->prepared))
		return false;
	if (input_consumed(req))
		return resp->action == UKN_RETURN && !resp->arg && !resp->len && !resp->generation;

	/* A short PUSH cannot authorize stale bytes from an earlier round. */
	if (resp->action == UKN_RETURN && resp->len > b->pushed_len)
		return false;
	if (resp->action == UKN_READ_MORE)
		return req->type == UKN_COPIED && req->result == UKN_DATA_SIZE &&
		       (req->nr == __NR_read || req->nr == __NR_pread64) &&
		       pushed && b->pushed_len == UKN_DATA_SIZE &&
		       resp->len == UKN_DATA_SIZE && resp->arg == 1 &&
		       !resp->generation && !resp->result;
	if (resp->action == UKN_MSG_OUT &&
	    (!pushed || !b->data || b->data->msg.copied > b->pushed_len))
		return false;
	if (resp->action == UKN_COPY_ADDR && (!pushed || b->pushed_len))
		return false;
	if (resp->generation &&
	    (resp->action != UKN_CONTINUE_REPORT || !is_clone_call(req->nr)))
		return false;
	if (b->retiring && req->type == UKN_HOST_RESULT && exec_call(req->nr))
		return resp->action == UKN_RETURN && !resp->len && !resp->arg &&
		       resp->result <= 0;
	/* The input chunks are positive. While exec_total is live, only
	 * CHECK_EMU produces a nonpositive result. No stage may follow it.
	 */
	if (exec_call(req->nr) && b->exec_total &&
	    req->type == UKN_HOST_RESULT && req->result <= 0)
		return !resp->len && !resp->arg && !b->stage &&
		       ((resp->action == UKN_RETURN && resp->result < 0) ||
			(!req->result && resp->action == UKN_SWITCH_EMU && !resp->result));
	if (exec_call(req->nr) &&
	    (req->type == UKN_SYSCALL || (req->type == UKN_HOST_RESULT && req->result > 0)))
		return valid_exec_reply(b, resp);
	if (req->type == UKN_EMU_WAIT) {
		if (!b->emu_waiter)
			return false;
		if (resp->action == UKN_CONTINUE_REPORT)
			return b->stage && !resp->len && !resp->result &&
			       !(resp->arg & ~UKN_STREAMS_MASK);
		return valid_wait_status(resp);
	}
	if (req->nr == __NR_ioctl && b->exec_total) {
		if (resp->action == UKN_EXEC_MORE)
			return !resp->len && !resp->arg &&
			       b->exec_sent < b->exec_total && resp->result == b->exec_sent;
		return resp->action == UKN_RETURN && !resp->len && !resp->arg &&
		       resp->result <= 0 && resp->result >= -MAX_ERRNO;
	}
	if (resp->action == UKN_EXEC_MORE || resp->action == UKN_CHECK_EMU ||
	    resp->action == UKN_SWITCH_EMU)
		return false;
	if (req->type == UKN_SYSCALL && req->nr == __NR_kill && req->result > 0)
		return resp->action == UKN_RETURN && !resp->len && !resp->arg &&
		       resp->result <= 0 && resp->result >= -MAX_ERRNO;
	if (pair_call(req->nr))
		return valid_pair_reply(req, resp);
	if (message_call(req->nr) &&
	    (req->type == UKN_SYSCALL || req->type == UKN_HOST_RESULT))
		return valid_message_reply(&b->messages, req, resp);
	if (message_action(resp->action))
		return false;
	if (resp->action == UKN_COPY_ADDR)
		return req->type == UKN_HOST_RESULT && is_accept_call(req->nr) &&
		       req->result >= 0 && resp->arg == 1 && !resp->len && !resp->result;
	if (req->type == UKN_COPIED && is_accept_call(req->nr))
		return resp->action == UKN_RETURN && !resp->len &&
		       (!req->result || resp->result < 0);
	if (req->type == UKN_FAULT)
		return resp->action == UKN_RETURN && !resp->len && !resp->arg &&
		       resp->result <= 0 && (resp->result || pushed);
	if (req->type == UKN_SYSCALL && req->nr == __NR_bpf)
		return !resp->arg && resp->len <= b->pushed_len &&
		       ((resp->action == UKN_RETURN && resp->result <= 0) ||
			(resp->action == UKN_INSTALL_FD && !resp->result));
	if (req->type == UKN_SYSCALL && req->nr == __NR_mmap)
		return resp->action == UKN_RETURN && !resp->len &&
		       !(resp->arg & ~(UKN_MMAP_F_NOEXEC | UKN_MMAP_F_HOST_BACKED)) &&
		       (resp->result < 0 || (!req->result && resp->result > 0));
	if (req->type == UKN_HOST_RESULT)
		return resp->action == UKN_RETURN && !resp->len &&
		       (resp->result == req->result ||
			((can_install(req->nr) || req->nr == __NR_close) &&
			 req->result >= 0 && resp->result < 0));
	if (req->type == UKN_SYSCALL && is_open_call(req->nr)) {
		if (resp->action == UKN_INSTALL_FD || resp->action == UKN_CONTINUE_REPORT)
			return (!req->result || (req->result == UKN_OPEN_LIBRARY &&
						 resp->action == UKN_CONTINUE_REPORT)) &&
			       req->input_len && b->xfer_phase == XFER_PULLED &&
			       !resp->len && !resp->arg && !resp->result;
		return resp->action == UKN_RETURN && !resp->len && !resp->arg &&
		       resp->result < 0;
	}
	if (resp->action == UKN_DELEGATE_SESSION)
		return req->type == UKN_SYSCALL && req->nr == __NR_ioctl &&
		       b->data && (u32)b->data->args[1] == UKN_CREATE &&
		       req->result >= 0 && !resp->arg && !resp->len && !resp->result;
	if (resp->action == UKN_INSTALL_FD)
		return req->type == UKN_SYSCALL && can_install(req->nr) &&
		       req->nr != __NR_ioctl &&
		       req->result >= 0 && !resp->arg && !resp->len && !resp->result;
	if (req->type == UKN_SYSCALL &&
	    (req->nr == __NR_close || req->nr == __NR_close_range ||
	     req->nr == __NR_fcntl) && !req->result &&
	    resp->action == UKN_CONTINUE_REPORT)
		return !resp->len && !resp->arg;
	if (req->type == UKN_SYSCALL &&
	    ((req->nr == __NR_close || req->nr == __NR_fcntl) && req->result == 1)) {
		if (resp->action == UKN_CONTINUE_REPORT)
			return !resp->len && !resp->arg;
		return resp->action == UKN_RETURN && !resp->len && resp->result < 0;
	}
	if (resp->action == UKN_CONTINUE_REPORT) {
		if (req->type != UKN_SYSCALL || !is_clone_call(req->nr) || req->result <= 0 ||
		    resp->len || resp->arg >= b->session->task_limit || !resp->generation)
			return false;
		if (b->pidns)
			return resp->result >= 1 && resp->result < PID_MAX_LIMIT;
		return resp->result == 0 || (resp->result >= 1 && resp->result < PID_MAX_LIMIT);
	}
	if (is_clone_call(req->nr))
		return resp->action == UKN_RETURN && !resp->len && resp->result < 0;
	return true;
}

static int answer_locked(struct session *s, const struct ukn_response *resp)
{
	struct binding *b;

	if (s->stopped)
		return -ESHUTDOWN;
	if (resp->slot >= s->task_limit)
		return -ENOENT;
	b = bound_slot(s, resp->slot);
	if (!b || b->state != BIND_ACTIVE || b->req_state != UKN_REQ_AWAITING ||
	    b->request.req.id != resp->id)
		return -ENOENT;
	if (b->transferring)
		return -EBUSY;
	if (!valid_transition(b, resp))
		return -EPROTO;
	finish_pending(b);
	withdraw(s, &b->cancel, false);
	b->answer = *resp;
	WRITE_ONCE(b->req_state, UKN_REQ_ANSWERED);
	wake_up_all(&b->replied);
	return 0;
}

static bool valid_response_format(const struct session *s, const struct ukn_response *resp)
{
	return resp->id && !resp->reserved[0] && !resp->reserved[1] && !resp->reserved[2] &&
	       resp->self_signal <= 64 && (!resp->self_signal || resp->action == UKN_RETURN) &&
	       resp->len <= UKN_DATA_SIZE &&
	       (message_action(resp->action) ||
		resp->arg < (resp->action == UKN_CONTINUE_REPORT ? s->task_limit : 6)) &&
	       (resp->action == UKN_RETURN || resp->action == UKN_COPY_IN ||
		resp->action == UKN_CHECK_OUT || resp->action == UKN_CONTINUE_REPORT ||
		resp->action == UKN_INSTALL_FD || resp->action == UKN_COPY_ADDR ||
		resp->action == UKN_EXEC_MORE || resp->action == UKN_CHECK_EMU ||
		resp->action == UKN_SWITCH_EMU ||
		resp->action == UKN_DELEGATE_SESSION || resp->action == UKN_READ_MORE ||
		message_action(resp->action));
}

static ssize_t respond(struct file *file, const char __user *buf, size_t len,
		       loff_t *pos)
{
	struct session *s = file->private_data;
	struct ukn_response resp;
	ssize_t done = 0;
	int err = 0;

	if (task_tgid(current) != s->owner)
		return -EPERM;
	if (!len || len % sizeof(resp))
		return -EINVAL;
	while (done < len) {
		if (copy_from_user(&resp, buf + done, sizeof(resp))) {
			err = -EFAULT;
			break;
		}
		if (!valid_response_format(s, &resp)) {
			err = -EINVAL;
			break;
		}
		spin_lock(&s->lock);
		err = answer_locked(s, &resp);
		spin_unlock(&s->lock);
		if (err)
			break;
		done += sizeof(resp);
	}
	return done ? done : err;
}

static int exchange_session(struct session *s, struct ukn_exchange __user *uarg)
{
	struct ukn_exchange ex;
	bool replied = false;
	int err = 0;

	if (copy_from_user(&ex, uarg, sizeof(ex)))
		return -EFAULT;
	if (ex.reserved || (ex.flags & ~UKN_EX_FLAGS_MASK) ||
	    !(ex.flags & (UKN_EX_REPLY | UKN_EX_RECV)))
		return -EINVAL;
	if (ex.flags & UKN_EX_PUSH_DATA) {
		if (!(ex.flags & UKN_EX_REPLY) || ex.push_len > UKN_SLOT_SIZE ||
		    ex.push_offset > UKN_SLOT_SIZE ||
		    ex.push_len > UKN_SLOT_SIZE - ex.push_offset ||
		    (ex.push_len && !ex.push_addr))
			return -EINVAL;
	}
	if (ex.flags & UKN_EX_REPLY) {
		if (!valid_response_format(s, &ex.resp))
			return -EINVAL;
	}
	if (ex.flags & UKN_EX_PULL_INLINE) {
		if (!(ex.flags & UKN_EX_RECV) || !ex.pull_addr || ex.pull_cap > UKN_SLOT_SIZE)
			return -EINVAL;
	}

	ex.out_flags = 0;
	ex.pull_offset = 0;
	ex.pull_len = 0;

	/* Phase 1: Submit reply (with optional inline PUSH). */
	if (ex.flags & UKN_EX_REPLY) {
		if (ex.flags & UKN_EX_PUSH_DATA) {
			struct ukn_transfer x = {
				.addr = ex.push_addr,
				.slot = ex.resp.slot,
				.direction = UKN_PUSH,
				.offset = ex.push_offset,
				.len = ex.push_len,
			};
			struct binding *b;
			size_t meta = 0, bytes = 0;
			u8 part = 0;
			u32 data_len = 0;
			u64 started = ktime_get_ns();

			if (ex.resp.slot >= s->task_limit)
				return -ENOENT;
			atomic_inc(&nr_active_windows);
			spin_lock(&s->lock);
			if (s->stopped) {
				err = -ESHUTDOWN;
			} else {
				b = bound_slot(s, ex.resp.slot);
				if (!b || b->state != BIND_ACTIVE ||
				    b->req_state != UKN_REQ_AWAITING ||
				    b->request.req.id != ex.resp.id) {
					err = -ENOENT;
				} else {
					x.id = b->request.req.id;
					x.task = b->request.req.task;
					x.call_id = b->request.req.call_id;
					x.generation = b->request.req.generation;
					err = prepare_transfer(b, &x, &meta, &part, &data_len);
				}
			}
			spin_unlock(&s->lock);
			if (err) {
				atomic_dec(&nr_active_windows);
				record_peak(&nr_longest_transfer_ns, ktime_get_ns() - started);
				return err;
			}

			err = copy_transfer_user(b, &x, meta, part, data_len, &bytes);
			if (!err) {
				atomic64_add(bytes, &nr_transfer_bytes);
				atomic64_inc(&nr_transfers);
			}
			spin_lock(&s->lock);
			if (!err) {
				b->push_mask |= part;
				b->xfer_phase = XFER_PUSHED;
				if (part & XFER_PART_DATA)
					b->pushed_len = data_len;
			}
			smp_store_release(&b->transferring, false);
			if (err) {
				if (s->stopped || b->req_state != UKN_REQ_AWAITING ||
				    b->request.req.id != ex.resp.id)
					wake_up_all(&b->replied);
			} else if (s->stopped || b->req_state != UKN_REQ_AWAITING ||
				   b->request.req.id != ex.resp.id) {
				err = s->stopped ? -ESHUTDOWN : -ENOENT;
				wake_up_all(&b->replied);
			} else {
				err = answer_locked(s, &ex.resp);
			}
			spin_unlock(&s->lock);
			atomic_dec(&nr_active_windows);
			record_peak(&nr_longest_transfer_ns, ktime_get_ns() - started);
			if (err)
				return err;
		} else {
			spin_lock(&s->lock);
			err = answer_locked(s, &ex.resp);
			spin_unlock(&s->lock);
			if (err)
				return err;
		}
		replied = true;
	}

	/* Phase 2: Receive next request (with optional inline PULL). */
	if (ex.flags & UKN_EX_RECV) {
		err = mutex_lock_interruptible(&s->reader);
		if (err) {
			if (replied) {
				err = 0;
				goto copy_out;
			}
			return err;
		}
		for (;;) {
			struct binding *rb = NULL;
			size_t meta = 0, bytes = 0;
			u8 inline_part = 0;
			u32 inline_off = 0, inline_len = 0, inline_data_len = 0;
			u64 started = 0;

			if (!ready(s)) {
				if (ex.flags & UKN_EX_NONBLOCK) {
					err = replied ? 0 : -EAGAIN;
					goto unlock_reader;
				}
				err = wait_event_interruptible(s->readable, ready(s));
				if (err) {
					err = replied ? 0 : err;
					goto unlock_reader;
				}
			}
			spin_lock(&s->lock);
			if (s->stopped) {
				ex.out_flags |= UKN_EX_STOPPED;
				spin_unlock(&s->lock);
				err = 0;
				goto unlock_reader;
			}
			if (!peek_event(s)) {
				spin_unlock(&s->lock);
				continue;
			}
			ex.req = s->peek;
			if ((ex.flags & UKN_EX_PULL_INLINE) && (ex.req.flags & UKN_REQ_PULL)) {
				rb = bound_slot(s, ex.req.slot);
				if (rb && rb->state == BIND_ACTIVE &&
				    rb->req_state == UKN_REQ_QUEUED &&
				    rb->request.req.id == ex.req.id &&
				    !rb->transferring && rb->data) {
					u32 dlen = ex.req.input_len;

					meta = ukn_metadata_size(&ex.req);
					if (ex.req.type == UKN_COPIED && dlen) {
						if (dlen <= ex.pull_cap) {
							inline_part = XFER_PART_DATA;
							inline_off = UKN_PAGE_SIZE;
							inline_len = dlen;
							inline_data_len = dlen;
						}
					} else if (!dlen) {
						if (meta <= ex.pull_cap) {
							inline_part = XFER_PART_META;
							inline_off = 0;
							inline_len = meta;
						}
					} else if (UKN_PAGE_SIZE + dlen <= ex.pull_cap) {
						inline_part = XFER_PART_META | XFER_PART_DATA;
						inline_off = 0;
						inline_len = UKN_PAGE_SIZE + dlen;
						inline_data_len = dlen;
					} else if (meta <= ex.pull_cap) {
						inline_part = XFER_PART_META;
						inline_off = 0;
						inline_len = meta;
					}
					if (inline_part) {
						rb->transferring = true;
						atomic_inc(&nr_active_windows);
						started = ktime_get_ns();
					}
				}
			}
			spin_unlock(&s->lock);

			if (inline_part) {
				struct ukn_transfer px = {
					.direction = UKN_PULL,
					.addr = ex.pull_addr + inline_off,
				};

				err = copy_transfer_user(rb, &px, meta, inline_part,
							 inline_data_len, &bytes);
				if (err) {
					spin_lock(&s->lock);
					smp_store_release(&rb->transferring, false);
					wake_up_all(&rb->replied);
					spin_unlock(&s->lock);
					atomic_dec(&nr_active_windows);
					record_peak(&nr_longest_transfer_ns,
						    ktime_get_ns() - started);
					err = replied ? 0 : err;
					goto unlock_reader;
				}
				atomic64_add(bytes, &nr_transfer_bytes);
				atomic64_inc(&nr_transfers);
			}

			ex.out_flags |= UKN_EX_GOT_REQ;
			if (inline_part) {
				ex.out_flags |= UKN_EX_PULLED;
				ex.pull_offset = inline_off;
				ex.pull_len = inline_len;
			}
			if (copy_to_user(uarg, &ex, sizeof(ex))) {
				if (inline_part) {
					spin_lock(&s->lock);
					smp_store_release(&rb->transferring, false);
					wake_up_all(&rb->replied);
					spin_unlock(&s->lock);
					atomic_dec(&nr_active_windows);
					record_peak(&nr_longest_transfer_ns,
						    ktime_get_ns() - started);
				}
				mutex_unlock(&s->reader);
				return -EFAULT;
			}

			spin_lock(&s->lock);
			if (!s->stopped) {
				take_event(s);
				if (inline_part && rb->state == BIND_ACTIVE &&
				    rb->req_state == UKN_REQ_AWAITING &&
				    rb->request.req.id == ex.req.id) {
					u8 req_pull = transfer_pull_required(&rb->request.req);

					rb->pull_mask |= inline_part;
					if ((rb->pull_mask & req_pull) == req_pull) {
						rb->xfer_phase = XFER_PULLED;
						if (input_consumed(&rb->request.req)) {
							if (cache_private(s, rb->data)) {
								rb->data = NULL;
							} else {
								WRITE_ONCE(rb->consumed, true);
								wake_up_all(&rb->replied);
							}
						}
					}
				}
			}
			if (inline_part) {
				smp_store_release(&rb->transferring, false);
				if (s->stopped || rb->req_state != UKN_REQ_AWAITING ||
				    rb->request.req.id != ex.req.id)
					wake_up_all(&rb->replied);
			}
			spin_unlock(&s->lock);
			if (inline_part) {
				atomic_dec(&nr_active_windows);
				record_peak(&nr_longest_transfer_ns, ktime_get_ns() - started);
			}
			mutex_unlock(&s->reader);
			return 0;
		}
unlock_reader:
		mutex_unlock(&s->reader);
	}

copy_out:
	if (!err && copy_to_user(uarg, &ex, sizeof(ex)))
		return -EFAULT;
	return err;
}

static __poll_t poll_session(struct file *file, poll_table *wait)
{
	struct session *s = file->private_data;

	if (task_tgid(current) != s->owner)
		return EPOLLERR;
	poll_wait(file, &s->readable, wait);
	if (READ_ONCE(s->stopped))
		return EPOLLHUP;
	return ready(s) ? EPOLLIN | EPOLLRDNORM : 0;
}

static int stage_exec(struct session *s, const struct ukn_stage_exec __user *arg);
static int provide_exec(struct session *s, const struct ukn_provide_exec __user *arg);
static int add_native_lib(struct session *s, const struct ukn_native_lib __user *arg);
static int set_rootfs_ioctl(struct session *s, const struct ukn_rootfs __user *uarg);
static int stage_mmap_ioctl(struct session *s, const struct ukn_stage_mmap __user *arg);
static int stage_ring_ioctl(struct session *s, const struct ukn_stage_ring __user *arg);
static int register_ring(struct session *s, const struct ukn_ring_config __user *uarg);
static int ring_wait_vcpu(struct session *s, struct ukn_ring_wait __user *uarg);
static int ring_commit_slot(struct session *s, u32 slot_idx);
static int set_pid1_image(struct session *s, const struct ukn_pid1_image __user *uarg);
static int set_kwbox_image(struct session *s, const struct ukn_pid1_image __user *uarg);
static int stage_memfd_ioctl(struct session *s, struct ukn_stage_memfd __user *uarg);
static int launch_native(struct session *s, const struct ukn_launch_native __user *uarg);
static int spawn_next(struct session *s, struct ukn_spawn_task __user *uarg);
static long spawn_anchor(struct session *s, struct ukn_spawn_task __user *uarg);
static long spawn_child(struct session *s, struct ukn_spawn_task __user *uarg);
static int spawn_setup(struct session *s, u64 work_id);
static int spawn_complete(struct session *s, const struct ukn_spawn_done __user *uarg);

static long session_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct session *s = file->private_data;
	struct binding *b;
	struct ukn_bind bind;
	struct ukn_signal request;
	u64 work_id;
	u32 slot, state;
	int err = 0;

	if (cmd == UKN_BIND_SLOT) {
		if (copy_from_user(&bind, (void __user *)arg, sizeof(bind)))
			return -EFAULT;
		return bind_launcher(s, &bind);
	}
	if (cmd == UKN_SPAWN_SETUP) {
		if (copy_from_user(&work_id, (void __user *)arg, sizeof(work_id)))
			return -EFAULT;
		return spawn_setup(s, work_id);
	}
	if (task_tgid(current) != s->owner)
		return -EPERM;

	switch (cmd) {
	case UKN_MEMORY: {
		struct ukn_memory memory;

		memory.pool_bytes = 0;
		memory.private_bytes = atomic64_read(&s->private_bytes);
		memory.peak_private_bytes = max_t(u64, memory.private_bytes,
						 atomic64_read(&s->peak_private_bytes));
		return copy_to_user((void __user *)arg, &memory, sizeof(memory)) ? -EFAULT : 0;
	}
	case UKN_FAIL_NEXT_ALLOC:
		if (arg != UKN_FAIL_REQUEST && arg != UKN_FAIL_BIND)
			return -EINVAL;
		spin_lock(&s->lock);
		if (s->stopped)
			err = -ESHUTDOWN;
		else if (cmpxchg(&s->fail_alloc, 0, (u32)arg))
			err = -EBUSY;
		spin_unlock(&s->lock);
		return err;
	case UKN_PAUSE_SUBMISSIONS:
		if (arg > 1)
			return -EINVAL;
		spin_lock(&s->lock);
		if (s->stopped)
			err = -ESHUTDOWN;
		else
			WRITE_ONCE(s->paused, arg);
		spin_unlock(&s->lock);
		wake_up_all(&s->readable);
		return err;
	case UKN_TRANSFER:
		return transfer_user(s, (const struct ukn_transfer __user *)arg);
	case UKN_EXCHANGE:
		return exchange_session(s, (struct ukn_exchange __user *)arg);
	case UKN_REGISTER_RING:
		return register_ring(s, (const struct ukn_ring_config __user *)arg);
	case UKN_RING_WAIT:
		return ring_wait_vcpu(s, (struct ukn_ring_wait __user *)arg);
	case UKN_WAKE_VCPU:
		wake_up(&s->vcpu_wq);
		return 0;
	case UKN_RING_COMMIT: {
		u32 rslot;

		if (get_user(rslot, (u32 __user *)arg))
			return -EFAULT;
		return ring_commit_slot(s, rslot);
	}
	case UKN_SET_PID1_IMAGE:
		return set_pid1_image(s, (const struct ukn_pid1_image __user *)arg);
	case UKN_SET_KWBOX_IMAGE:
		return set_kwbox_image(s, (const struct ukn_pid1_image __user *)arg);
	case UKN_STAGE_MEMFD:
		return stage_memfd_ioctl(s, (struct ukn_stage_memfd __user *)arg);
	case UKN_LAUNCH_NATIVE:
		return launch_native(s, (const struct ukn_launch_native __user *)arg);
	case UKN_SPAWN_NEXT:
		return spawn_next(s, (struct ukn_spawn_task __user *)arg);
	case UKN_SPAWN_ANCHOR:
		return spawn_anchor(s, (struct ukn_spawn_task __user *)arg);
	case UKN_SPAWN_CHILD:
		return spawn_child(s, (struct ukn_spawn_task __user *)arg);
	case UKN_SPAWN_COMPLETE:
		return spawn_complete(s, (const struct ukn_spawn_done __user *)arg);
	case UKN_SIGNAL:
		if (copy_from_user(&request, (void __user *)arg, sizeof(request)))
			return -EFAULT;
		return signal_task(s, &request);
	case UKN_STAGE_EXEC:
		return stage_exec(s, (const struct ukn_stage_exec __user *)arg);
	case UKN_PROVIDE_EXEC:
		return provide_exec(s, (const struct ukn_provide_exec __user *)arg);
	case UKN_ADD_NATIVE_LIB:
		return add_native_lib(s, (const struct ukn_native_lib __user *)arg);
	case UKN_SET_ROOTFS:
		return set_rootfs_ioctl(s, (const struct ukn_rootfs __user *)arg);
	case UKN_STAGE_MMAP:
		return stage_mmap_ioctl(s, (const struct ukn_stage_mmap __user *)arg);
	case UKN_STAGE_RING:
		return stage_ring_ioctl(s, (const struct ukn_stage_ring __user *)arg);
	case UKN_SLOT_STATE:
		if (get_user(slot, (u32 __user *)arg))
			return -EFAULT;
		if (slot >= s->task_limit)
			return -EINVAL;
		spin_lock(&s->lock);
		b = bound_slot(s, slot);
		state = b ? (b->state == BIND_RESERVED ? 1 : 2) : 0;
		spin_unlock(&s->lock);
		return put_user(state, (u32 __user *)arg);
	case UKN_STOP:
		stop_session(s);
		return 0;
	default:
		return -ENOTTY;
	}
}

static int release_session(struct inode *inode, struct file *file)
{
	struct session *s = file->private_data;

	spin_lock(&bind_lock);
	hash_del(&s->owner_node);
	spin_unlock(&bind_lock);
	stop_session(s);
	kref_put(&s->refs, free_session);
	return 0;
}

static const struct file_operations session_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = session_ioctl,
	.poll = poll_session,
	.read = receive,
	.write = respond,
	.release = release_session,
};

static struct file *alloc_session_file(const struct ukn_config *cfg,
				       struct ukn_root *parent_root)
{
	struct ukn_root *root = parent_root;
	struct session *s;
	struct file *f;
	bool is_root = !parent_root;
	unsigned long flags;

	if (!root) {
		root = alloc_root(cfg->task_limit);
		if (IS_ERR(root))
			return ERR_CAST(root);
	} else {
		kref_get(&root->refs);
	}
	s = kvzalloc(sizeof(*s), GFP_KERNEL_ACCOUNT);
	if (!s) {
		kref_put(&root->refs, free_root);
		return ERR_PTR(-ENOMEM);
	}
	s->owner = get_pid(task_tgid(current));
	s->root = root;
	s->is_root = is_root;
	INIT_LIST_HEAD(&s->root_link);
	s->task_limit = min(cfg->task_limit, root->task_limit);
	s->queue_limit = min(cfg->queue_limit, s->task_limit);
	atomic_inc(&nr_sessions);
	kref_init(&s->refs);
	mutex_init(&s->reader);
	mutex_init(&s->signal_lock);
	spin_lock_init(&s->lock);
	spin_lock_init(&s->pidns_lock);
	spin_lock_init(&s->ring_sq_lock);
	INIT_WORK(&s->ring_free_work, ring_free_work_fn);
	xa_init(&s->pidns_table);
	xa_init(&s->bound);
	xa_init_flags(&s->staged_memfds, XA_FLAGS_ALLOC);
	INIT_LIST_HEAD(&s->members);
	INIT_LIST_HEAD(&s->control);
	INIT_LIST_HEAD(&s->ordinary);
	init_waitqueue_head(&s->readable);
	init_waitqueue_head(&s->space);
	init_waitqueue_head(&s->vcpu_wq);
	spin_lock_irqsave(&root->spawn_lock, flags);
	if (is_root)
		root->root_session = s;
	list_add_tail(&s->root_link, &root->sessions);
	spin_unlock_irqrestore(&root->spawn_lock, flags);
	spin_lock(&bind_lock);
	hash_add(owners, &s->owner_node, (unsigned long)s->owner);
	spin_unlock(&bind_lock);
	f = anon_inode_getfile("[unkernel]", &session_fops, s, O_RDWR | O_CLOEXEC);
	if (IS_ERR(f)) {
		spin_lock(&bind_lock);
		hash_del(&s->owner_node);
		spin_unlock(&bind_lock);
		kref_put(&s->refs, free_session);
	}
	return f;
}

/* A private tmpfs needs neither a host mountpoint nor mount privileges.
 * The last dirfd or open file releases the mount, including on SIGKILL.
 * Accept no caller-supplied filesystem, mount options or host path.
 */
static long private_tmpfs(unsigned long mib)
{
	struct file_system_type *type;
	struct vfsmount *mnt;
	struct path root;
	struct file *dir;
	char options[64];
	int fd;

	if (!mib || mib > 65536)
		return -EINVAL;
	type = get_fs_type("tmpfs");
	if (!type)
		return -ENODEV;
	snprintf(options, sizeof(options), "mode=0700,size=%lum", mib);
	mnt = vfs_kern_mount(type, 0, "tmpfs", options);
	module_put(type->owner);
	if (IS_ERR(mnt))
		return PTR_ERR(mnt);
	mnt->mnt_flags |= MNT_NOSUID | MNT_NODEV;
	root = (struct path){ .mnt = mnt, .dentry = mnt->mnt_root };
	dir = dentry_open(&root, O_DIRECTORY | O_RDONLY, current_cred());
	mntput(mnt);
	if (IS_ERR(dir))
		return PTR_ERR(dir);
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		fput(dir);
	else
		fd_install(fd, dir);
	return fd;
}

static long create_session(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct ukn_config cfg;
	struct file *sf;
	int fd;

	if (cmd != UKN_CREATE && cmd != UKN_TMPFS)
		return -ENOTTY;
	if ((file->f_mode & (FMODE_READ | FMODE_WRITE)) != (FMODE_READ | FMODE_WRITE))
		return -EPERM;
	if (inode_permission(file_mnt_idmap(file), file_inode(file),
			     MAY_READ | MAY_WRITE))
		return -EPERM;
	if (cmd == UKN_TMPFS)
		return private_tmpfs(arg);
	if (copy_from_user(&cfg, (void __user *)arg, sizeof(cfg)))
		return -EFAULT;
	if (cfg.version != UKN_VERSION || cfg.reserved ||
	    !cfg.task_limit || cfg.task_limit > UKN_MAX_TASKS ||
	    !cfg.queue_limit || cfg.queue_limit > cfg.task_limit)
		return -EINVAL;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;
	sf = alloc_session_file(&cfg, NULL);
	if (IS_ERR(sf)) {
		put_unused_fd(fd);
		return PTR_ERR(sf);
	}
	fd_install(fd, sf);
	return fd;
}

static const struct proc_ops control_ops = {
	.proc_ioctl = create_session,
};

/* Resolve unexported kernel entries (kernel_clone, sys_setns, sys_execveat,
 * kill_pid_info) via disabled temporary kprobes.
 */
typedef long (*native_wrapper)(const struct pt_regs *);
static native_wrapper host_setns __ro_after_init;
static native_wrapper host_setsid __ro_after_init;
static native_wrapper host_setpgid __ro_after_init;
static native_wrapper host_exit __ro_after_init;
static native_wrapper host_exit_group __ro_after_init;

#ifdef CONFIG_HAVE_STATIC_CALL_INLINE
DEFINE_STATIC_CALL_NULL(ukn_kernel_clone, kernel_clone);
#define run_clone static_call(ukn_kernel_clone)
#else
static typeof(&kernel_clone) run_clone __ro_after_init;
#endif

static int __init find_entry(const char *name, unsigned long *target, bool direct)
{
	struct kprobe probe = {
		.symbol_name = name, .flags = KPROBE_FLAG_DISABLED,
	};
	char symbol[KSYM_SYMBOL_LEN];
	size_t len = strlen(name);
	unsigned long addr;
	int err;

	if (IS_ENABLED(CONFIG_CFI) || IS_ENABLED(CONFIG_ARM64_BTI_KERNEL))
		return -EOPNOTSUPP;
	err = register_kprobe(&probe);
	if (err)
		return err;
	addr = (unsigned long)probe.addr;
	unregister_kprobe(&probe);
	sprint_symbol(symbol, addr);
#ifdef CONFIG_X86_KERNEL_IBT
	if (str_has_prefix(symbol, name) && str_has_prefix(symbol + len, "+0x4/")) {
		u32 insn;

		addr -= ENDBR_INSN_SIZE;
		if (copy_from_kernel_nofault(&insn, (void *)addr, sizeof(insn)))
			return -EOPNOTSUPP;
		/* Linux seals direct-only functions at boot. Such a symbol
		 * must never become the target of an indirect branch.
		 */
		if (insn != gen_endbr() && !(direct && insn == gen_endbr_poison()))
			return -EOPNOTSUPP;
		if (direct)
			pr_info("%s entry is %s\n", name,
				insn == gen_endbr() ? "ENDBR" : "sealed for direct calls");
		sprint_symbol(symbol, addr);
	} else {
		return -EOPNOTSUPP;
	}
#endif
	if (!str_has_prefix(symbol, name) || !str_has_prefix(symbol + len, "+0x0/"))
		return -EINVAL;
	*target = addr;
	return 0;
}

static int __init init_guest_signal(void)
{
	unsigned long addr;
	int err = find_entry("kill_pid_info", &addr, IS_ENABLED(CONFIG_HAVE_STATIC_CALL_INLINE));

	if (err)
		return err;
#ifdef CONFIG_HAVE_STATIC_CALL_INLINE
	static_call_update(ukn_kill_pid_info, (typeof(&kill_pid_info))addr);
#else
	deliver_guest_signal = (typeof(&kill_pid_info))addr;
#endif
	return 0;
}

static int __init init_host_clone(void)
{
	unsigned long addr;
	int err = find_entry("kernel_clone", &addr, IS_ENABLED(CONFIG_HAVE_STATIC_CALL_INLINE));

	if (err)
		return err;
#ifdef CONFIG_HAVE_STATIC_CALL_INLINE
	static_call_update(ukn_kernel_clone, (typeof(&kernel_clone))addr);
#else
	run_clone = (typeof(&kernel_clone))addr;
#endif
	return 0;
}

static int __init find_wrapper(const char *name, native_wrapper *target)
{
	unsigned long addr;
	int err = find_entry(name, &addr, false);

	if (!err)
		*target = (native_wrapper)addr;
	return err;
}

/* Mirror kernel/fork.c's clone/clone3 checks for the supported subset and
 * normalize fork/vfork/clone/clone3 into a zero-initialized kernel_clone_args.
 */
static long prepare_clone(struct kernel_clone_args *kargs, unsigned int nr,
			  const unsigned long *args)
{
	u64 flags = args[0];
	int kind;

	memset(kargs, 0, sizeof(*kargs));
#ifdef CONFIG_X86_64
	if (nr == __NR_fork || nr == __NR_vfork) {
		flags = SIGCHLD;
		if (nr == __NR_vfork)
			flags |= CLONE_VM | CLONE_VFORK;
		kargs->flags = flags & ~CSIGNAL;
		kargs->exit_signal = SIGCHLD;
		goto classify;
	}
#endif
	if (nr == __NR_clone3) {
		struct clone_args a;
		size_t size = args[1];
		int err;

		if (size > PAGE_SIZE)
			return -E2BIG;
		if (size < CLONE_ARGS_SIZE_VER0)
			return -EINVAL;
		err = copy_struct_from_user(&a, sizeof(a), (void __user *)args[0], size);
		if (err)
			return err;
		flags = a.flags;
		if ((flags & (CLONE_DETACHED | (CSIGNAL & ~CLONE_NEWTIME))) ||
		    a.exit_signal > CSIGNAL || !valid_signal(a.exit_signal) ||
		    (a.exit_signal && (flags & (CLONE_THREAD | CLONE_PARENT))) ||
		    ((flags & CLONE_SIGHAND) && (flags & CLONE_CLEAR_SIGHAND)) ||
		    ((flags & CLONE_INTO_CGROUP) &&
		     (a.cgroup > INT_MAX || size < CLONE_ARGS_SIZE_VER2)) ||
		    !!a.set_tid != !!a.set_tid_size || a.set_tid_size > MAX_PID_NS_LEVEL ||
		    !!a.stack != !!a.stack_size ||
		    (a.stack && !access_ok(u64_to_user_ptr(a.stack), a.stack_size)))
			return -EINVAL;
		if (a.set_tid || (flags & CLONE_NEWTIME))
			return -EOPNOTSUPP;
		/* Keep glibc's signal-resetting spawn fallback until Guest
		 * supports CLONE_CLEAR_SIGHAND.
		 */
		if (flags & CLONE_CLEAR_SIGHAND)
			return -ENOSYS;
		kargs->flags = flags;
		kargs->exit_signal = a.exit_signal;
		kargs->stack = a.stack + a.stack_size;
		kargs->stack_size = a.stack_size;
		kargs->parent_tid = u64_to_user_ptr(a.parent_tid);
		kargs->child_tid = u64_to_user_ptr(a.child_tid);
		kargs->tls = a.tls;
		flags |= a.exit_signal;
	} else {
		kargs->flags = flags & ~CSIGNAL;
		kargs->exit_signal = flags & CSIGNAL;
		kargs->stack = args[1];
		kargs->stack_size = 0;
		kargs->parent_tid = (int __user *)args[2];
#ifdef CONFIG_X86_64
		kargs->child_tid = (int __user *)args[3];
		kargs->tls = args[4];
#else
		kargs->tls = args[3];
		kargs->child_tid = (int __user *)args[4];
#endif
	}
#ifdef CONFIG_X86_64
classify:
#endif
	kind = ukn_clone_classify(flags);
	return kind < 0 ? kind : (long)flags;
}

/* Fork needs a complete registry before the host copies its FD table.
 * Reject outstanding reservations instead of waiting for a blocking open
 * or accept under the guest's table lock.
 */
static int copy_runtime(struct runtime_files *rt, struct runtime_files **dest,
			unsigned int *inherited)
{
	struct runtime_files *copy = new_runtime();
	struct runtime_fd *entry;
	unsigned long fd;
	unsigned int count = 0;
	int err = 0;

	if (!copy)
		return -ENOMEM;
	mutex_lock(&rt->fd_lock);
	if (fd_copy_in_progress(rt) || !xa_empty(&rt->replacing)) {
		err = -EAGAIN;
		goto out;
	}
	xa_for_each(&rt->files, fd, entry) {
		struct file *file = fget(fd);

		if (file)
			fput(file);
		if (file != entry->file) {
			err = -EAGAIN;
			goto out;
		}
		err = xa_insert(&copy->files, fd, entry, GFP_KERNEL);
		if (err)
			goto out;
		refcount_inc(&entry->refs);
		count++;
	}
	/* Publish the complete registry snapshot before dropping fd_lock. */
	smp_store_release(&rt->copying, true);
	*dest = copy;
	*inherited = count;
out:
	mutex_unlock(&rt->fd_lock);
	if (err)
		put_runtime(copy, false);
	return err;
}

/* execveat drops the child's old mm, but a vfork parent still owns it.
 * Keep the child's record until the parent resumes, even if EXIT was
 * consumed already. An interrupted vfork can return before mm_release().
 */
static long clone_bound(struct binding *child, struct kernel_clone_args *kargs)
{
	const u64 shared = CLONE_VM | CLONE_VFORK;
	long pid;

	if ((kargs->flags & shared) != shared)
		return run_clone(kargs);
	refcount_inc(&child->refs);
	pid = run_clone(kargs);
	if (pid > 0 && !fatal_signal_pending(current) && child->vfork_exec_len)
		vm_munmap(child->vfork_exec_addr, child->vfork_exec_len);
	release_binding(child);
	return pid;
}

static long create_task(struct binding *b, struct kernel_clone_args *kargs, u32 slot,
			u32 generation, u64 flags, pid_t target_tid)
{
	struct session *s = b->session;
	struct ukn_pidns *pns = b->pidns;
	struct binding *child;
	int kind = ukn_clone_classify(flags);
	long result;

	if (kind < 0)
		return kind;
	if (pns) {
		if (!pidns_is_valid_target(s->root, pns) ||
		    target_tid < 1 || target_tid >= PID_MAX_LIMIT)
			return -EPERM;
	}
	child = new_binding(s, slot, generation);
	if (!child)
		return -ENOMEM;
	spin_lock(&s->lock);
	result = reserve_binding(child);
	spin_unlock(&s->lock);
	if (result) {
		kfree(child);
		return result;
	}

	if (pns) {
		spin_lock(&s->pidns_lock);
		if (pns->dying) {
			spin_unlock(&s->pidns_lock);
			result = -ESHUTDOWN;
			goto rollback;
		}
		pns->active_tasks++;
		spin_unlock(&s->pidns_lock);
	}

	if (kind == UKN_CLONE_PROCESS) {
		result = copy_runtime(b->runtime, &child->runtime, &child->inherited_fds);
		if (result)
			goto rollback_pidns;
	}

	if (pns) {
		const struct cred *orig = get_cred(current_cred());
		pid_t tid = target_tid;
		int attempt;

		for (attempt = 0; attempt < 4; attempt++) {
			struct cred *elevated = prepare_creds();
			const struct cred *old;

			if (!elevated) {
				result = -ENOMEM;
				break;
			}
			cap_raise(elevated->cap_effective, CAP_CHECKPOINT_RESTORE);
			kargs->set_tid = &tid;
			kargs->set_tid_size = 1;
			b->child = child;
			b->clone_orig_cred = orig;

			old = override_creds(elevated);
			result = clone_bound(child, kargs);
			revert_creds(old);
			put_cred(elevated);

			if (!b->child) {
				put_cred(orig);
				return result;
			}
			b->child = NULL;
			b->clone_orig_cred = NULL;
			if (result != -EEXIST || attempt == 3)
				break;
			atomic_inc(&nr_set_tid_retries);
			usleep_range(50, 200);
		}
		put_cred(orig);
		if (result == -EEXIST)
			atomic_inc(&nr_set_tid_collisions);
	} else {
		b->child = child;
		result = clone_bound(child, kargs);
		/* A successful clone consumed the reservation in on_fork. The child
		 * may already have exited and its slot may have been reused.
		 */
		if (!b->child)
			return result;
		b->child = NULL;
	}

	if (child->runtime)
		finish_fd_copy(b->runtime);
rollback_pidns:
	if (pns)
		pidns_put_task(pns);
rollback:
	spin_lock(&s->lock);
	release_index(child);
	spin_unlock(&s->lock);
	put_runtime(child->runtime, false);
	kfree(child);
	return result;
}

struct stream_io {
	struct iov_iter iter;
	struct iovec fast[UIO_FASTIOV];
	struct iovec *allocated;
	struct file *placeholder;
};

static bool read_call(unsigned int nr)
{
	return nr == __NR_read || nr == __NR_readv || nr == __NR_pread64 ||
	       nr == __NR_preadv || nr == __NR_preadv2 || nr == __NR_getdents64;
}

static bool write_call(unsigned int nr)
{
	return nr == __NR_write || nr == __NR_writev || nr == __NR_pwrite64 ||
	       nr == __NR_pwritev || nr == __NR_pwritev2;
}

static bool vector_call(unsigned int nr)
{
	return nr == __NR_readv || nr == __NR_writev ||
	       nr == __NR_preadv || nr == __NR_pwritev ||
	       nr == __NR_preadv2 || nr == __NR_pwritev2;
}

static int copy_bounded_path(char *dst, size_t limit, unsigned long address)
{
	long len = strncpy_from_user(dst, (const char __user *)address, limit);

	if (len < 0)
		return len;
	if (len == limit)
		return -ENAMETOOLONG;
	return len + 1; /* includes NUL */
}

static long prepare_stream(struct stream_io *io, unsigned int nr, const unsigned long *args)
{
	void __user *ptr = (void __user *)args[1];
	unsigned int direction = read_call(nr) ? ITER_DEST : ITER_SOURCE;
	size_t len;

	switch (nr) {
	case __NR_read:
	case __NR_write:
	case __NR_pread64:
	case __NR_pwrite64:
	case __NR_getdents64:
		len = nr == __NR_getdents64 ? (u32)args[2] : args[2];
		if (!access_ok(ptr, len))
			return -EFAULT;
		iov_iter_ubuf(&io->iter, direction, ptr, len);
		return 0;
	case __NR_readv:
	case __NR_writev:
	case __NR_preadv:
	case __NR_pwritev:
	case __NR_preadv2:
	case __NR_pwritev2:
		/* lib/iov_iter.c checks signed lengths and address ranges, caps
		 * the sum at MAX_RW_COUNT, and handles empty and single vectors.
		 * Keep that snapshot through both the fault check and copyout.
		 */
		if (args[2] > UIO_MAXIOV)
			return -EINVAL;
		io->allocated = io->fast;
		return import_iovec(direction, ptr, args[2], ARRAY_SIZE(io->fast),
				    &io->allocated, &io->iter);
	case __NR_fcntl:
		switch ((u32)args[1]) {
		case F_SETFD:
		case F_GETFL:
		case F_SETOWN:
		case F_DUPFD:
		case F_DUPFD_CLOEXEC:
			return 0;
		case F_SETFL:
			return args[2] & (FASYNC | O_DIRECT | O_NOATIME) ? -EINVAL : 0;
		default:
			return -EOPNOTSUPP;
		}
	default:
		return 0;
	}
}

/* Fixed-size output size for fstat / uname / output-only ioctl commands, or 0. */
static unsigned int stream_output_size(unsigned int nr, const unsigned long *args,
				       unsigned int *arg_out)
{
	if (nr == __NR_fstat) {
		*arg_out = 1;
		return sizeof(struct stat);
	}
	if (nr == __NR_uname) {
		*arg_out = 0;
		return sizeof(struct new_utsname);
	}
	if (nr == __NR_ioctl) {
		*arg_out = 2;
		switch ((u32)args[1]) {
		case TCGETS2:
			return sizeof(struct termios2);
		case TCGETS:
			return sizeof(struct termios);
		case TIOCGWINSZ:
			return sizeof(struct winsize);
		case TIOCGPTN:
		case TIOCGPGRP:
		case FIONREAD:
			return sizeof(int);
		case IOCTL_VM_SOCKETS_GET_LOCAL_CID:
			return sizeof(u32);
		case BLKGETSIZE64:
			return sizeof(u64);
		}
	}
	return 0;
}

static unsigned int ioctl_input_size(u32 cmd)
{
	switch (cmd) {
	case TCSETS:
	case TCSETSW:
	case TCSETSF:
		return sizeof(struct termios);
	case TCSETS2:
	case TCSETSW2:
	case TCSETSF2:
		return sizeof(struct termios2);
	case TIOCSWINSZ:
		return sizeof(struct winsize);
	case TUNSETFILTEREBPF:
	case TUNSETSTEERINGEBPF:
	case FIOASYNC:
	case FIONBIO:
	case TIOCSPTLCK:
	case TIOCSPGRP:
		return sizeof(int);
	case EXT4_IOC_RESIZE_FS:
		return sizeof(u64);
	default:
		return 0;
	}
}

static long stream_output(unsigned int nr, const unsigned long *args,
			  struct ukn_slot *slot, const struct ukn_response *resp)
{
	unsigned int arg = 0, size = stream_output_size(nr, args, &arg);

	if (!size || resp->result || resp->arg != arg || resp->len != size)
		return -EPROTO;
	return copy_to_user((void __user *)args[arg], slot->data, size) ? -EFAULT : 0;
}

static bool reply_ready(struct binding *b)
{
	return READ_ONCE(b->req_state) == UKN_REQ_ANSWERED || READ_ONCE(b->session->stopped) ||
	       READ_ONCE(b->consumed);
}

static bool cancellable(u32 type, unsigned int nr)
{
	if (message_call(nr))
		return type == UKN_SYSCALL || type == UKN_HOST_RESULT;
	if (is_accept_call(nr) || is_open_call(nr))
		return type == UKN_HOST_RESULT;
	return type == UKN_COPIED ||
	       (type == UKN_SYSCALL && (nr == __NR_connect || nr == __NR_getcwd ||
					nr == __NR_sendfile || nr == __NR_splice ||
					wait_family(nr)));
}

/* The guest may sleep in a pipe, terminal or socket operation. A
 * signal requests cancellation once. Retain the request identity through
 * the final report even when the input pages have already been released.
 */
static int wait_reply(struct binding *b, u32 type, unsigned int nr, u64 id,
		      u32 prepared, struct ukn_response *resp)
{
	struct session *s = b->session;
	struct ukn_slot *input;
	/* A nested UKN_FAULT must not inherit cancellation from the outer
	 * prepared syscall during copy_to_user.
	 */
	bool interruptible = (type == UKN_SYSCALL && prepared) || cancellable(type, nr);
	bool cancelled = false;
	int err;

again:
	if (!cancelled && interruptible &&
	    wait_event_interruptible(b->replied, reply_ready(b))) {
		spin_lock(&s->lock);
		if (b->req_state != UKN_REQ_ANSWERED && !s->stopped && task_sigpending(current)) {
			publish_locked(b, UKN_CANCEL_SYSCALL, nr, id, 0, 0, 0, 0);
			atomic_inc(&nr_cancellations);
			cancelled = true;
		}
		spin_unlock(&s->lock);
		if (cancelled)
			wake_up_all(&s->readable);
	}
	err = wait_event_killable(b->replied, reply_ready(b));
	spin_lock(&s->lock);
	if (b->consumed && !err && !s->stopped && b->req_state != UKN_REQ_ANSWERED) {
		/* Only a scalar result is still possible. Do the potentially
		 * sleeping free on the original thread, outside the window.
		 */
		b->consumed = false;
		input = b->data;
		b->data = NULL;
		spin_unlock(&s->lock);
		free_private(s, input);
		goto again;
	}
	if (s->stopped || err) {
		err = s->stopped ? -ESHUTDOWN : -EINTR;
		finish_pending(b);
		/* An unpublished syscall can disappear. The guest may
		 * still need an already delivered request's cancellation.
		 */
		if (!list_empty(&b->request.link)) {
			withdraw(s, &b->request, b->req_ordinary);
			withdraw(s, &b->cancel, false);
		}
		spin_unlock(&s->lock);
		/* Pair with transfer_window before freeing private pages. */
		wait_event(b->replied, !smp_load_acquire(&b->transferring));
		return err;
	}
	*resp = b->answer;
	WRITE_ONCE(b->req_state, UKN_REQ_IDLE);
	WRITE_ONCE(b->activated, true);
	spin_unlock(&s->lock);
	/* Readiness waits always report EINTR, including with SA_RESTART. */
	if (cancelled && !wait_family(nr) &&
	    resp->action == UKN_RETURN && resp->result == -EINTR)
		return -ERESTARTSYS;
	return 0;
}

#include "guest_ring.h"

static int exchange_req(struct binding *b, u32 type, u32 nr, s64 result,
			u8 req_flags, u32 prepared, u32 input_len, u64 map_id,
			struct ukn_response *resp)
{
	struct session *s = b->session;
	u64 id;
	int ring_err = 0;

	if (ring_exchange_req(b, type, nr, result, req_flags, prepared,
			      input_len, resp, &ring_err))
		return ring_err;

	spin_lock(&s->lock);
	/* Only the first request needs an ordinary queue credit. No private
	 * FD lock or transfer window is held while waiting.
	 */
	while (!s->stopped && type == UKN_SYSCALL && s->queued >= s->queue_limit) {
		int err;

		atomic_inc(&nr_waiting_space);
		spin_unlock(&s->lock);
		err = wait_event_interruptible_exclusive(s->space, READ_ONCE(s->stopped) ||
					       READ_ONCE(s->queued) < s->queue_limit);
		atomic_dec(&nr_waiting_space);
		if (err)
			return wait_family(nr) ? -EINTR : err;
		spin_lock(&s->lock);
	}
	if (s->stopped || b->req_state != UKN_REQ_IDLE) {
		int err = s->stopped ? -ESHUTDOWN : -EBUSY;

		spin_unlock(&s->lock);
		return err;
	}
	b->consumed = false;
	id = publish_locked(b, type, nr, result, req_flags, prepared, input_len, map_id);
	spin_unlock(&s->lock);
	wake_up_all(&s->readable);
	{
		int err = wait_reply(b, type, nr, id, prepared, resp);

		if (err || !resp->self_signal)
			return err;
		send_sig(resp->self_signal, current, 0);
		return 0;
	}
}

static inline int exchange_pull(struct binding *b, u32 type, u32 nr, s64 result,
				u32 input_len, struct ukn_response *resp)
{
	return exchange_req(b, type, nr, result, UKN_REQ_PULL, 0, input_len, 0, resp);
}

static inline int exchange_scalar(struct binding *b, u32 type, u32 nr, s64 result,
				  struct ukn_response *resp)
{
	return exchange_req(b, type, nr, result, 0, 0, 0, 0, resp);
}

static inline int exchange_prepared(struct binding *b, u32 nr, s64 result,
				    u32 prepared, u32 input_len, struct ukn_response *resp)
{
	return exchange_req(b, UKN_SYSCALL, nr, result, UKN_REQ_PULL, prepared, input_len, 0, resp);
}

static inline int exchange_fault(struct binding *b, s64 offset, u64 map_id,
				 struct ukn_response *resp)
{
	return exchange_req(b, UKN_FAULT, __NR_mmap, offset, 0, 0, 0, map_id, resp);
}

static int write_socket_address(struct ukn_slot *slot, unsigned long address,
				unsigned long length);

/* Elide the permission round only for a complete, resident scalar buffer.
 * Never resolve a fault speculatively. In particular an untouched guest
 * mapping must take the regular nested fault path after FD validation.
 */
static u32 prepare_resident_io(struct ukn_slot *slot, const unsigned long *args, bool input)
{
	void __user *buf = (void __user *)args[1];
	unsigned long len = args[2];

	if (!len || len > UKN_DATA_SIZE || !access_ok(buf, len))
		return 0;
	if (input) {
		unsigned long left;

		pagefault_disable();
		left = __copy_from_user_inatomic(slot->data, buf, len);
		pagefault_enable();
		if (left)
			return 0;
	} else {
		struct page *pages[UKN_DATA_SIZE / PAGE_SIZE + 1];
		int count = DIV_ROUND_UP(offset_in_page(buf) + len, PAGE_SIZE);
		int got = get_user_pages_fast_only(args[1], count, FOLL_WRITE, pages);
		int i;

		/* Like CHECK_OUT this is a probe. No pin spans a queue wait,
		 * and the final copy_to_user still handles concurrent unmaps.
		 */
		for (i = 0; i < got; i++)
			put_page(pages[i]);
		if (got != count)
			return 0;
	}
	atomic64_inc(&nr_prepared_calls);
	return len;
}

#include "guest_fds.h"
#include "guest_bpf.h"
#include "guest_exec.h"
#include "guest_pidns.h"
#include "guest_rights.h"
#include "guest_socket.h"
#include "guest_message.h"
#include "guest_wait.h"
#include "runtime_files.h"
#include "guest_paths.h"
#include "guest_mmap.h"
#include "guest_ukn.h"

static long guest_ioctl_in(struct binding *b, struct ukn_slot *slot,
			   const unsigned long *args, unsigned int len)
{
	struct ukn_response resp;
	int err;

	if (copy_from_user(slot->data, (void __user *)args[2], len))
		return -EFAULT;
	err = exchange_pull(b, UKN_SYSCALL, __NR_ioctl, 0, len, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.len || resp.result > 0)
		return -EPROTO;
	return resp.result;
}

static long guest_sethostname(struct binding *b, struct ukn_slot *slot,
			      const unsigned long *args)
{
	struct ukn_response resp;
	long len = (long)args[1];
	int err;

	if (len < 0 || len > __NEW_UTS_LEN)
		return -EINVAL;
	if (len && copy_from_user(slot->data, (const void __user *)args[0], len))
		return -EFAULT;
	err = exchange_pull(b, UKN_SYSCALL, __NR_sethostname, 0, (u32)len, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.len || resp.result > 0)
		return -EPROTO;
	return resp.result;
}

/* Marshal the LP64 Linux lock layout. Locks belong to guest tasks
 * and inodes, never to the runtime's shared host file table.
 */
static long guest_fcntl_lock(struct binding *b, struct ukn_slot *slot,
			     const unsigned long *args)
{
	struct ukn_response resp;
	void __user *ptr = (void __user *)args[2];
	bool query = (u32)args[1] == F_GETLK;
	int err;

	BUILD_BUG_ON(sizeof(struct flock) != 32);
	if (copy_from_user(slot->data, ptr, sizeof(struct flock)))
		return -EFAULT;
	err = exchange_pull(b, UKN_SYSCALL, __NR_fcntl, 0, sizeof(struct flock), &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.result > 0 ||
	    resp.len != (query && !resp.result ? sizeof(struct flock) : 0))
		return -EPROTO;
	if (resp.len) {
		if (resp.arg != 2)
			return -EPROTO;
		if (copy_to_user(ptr, slot->data, resp.len))
			return -EFAULT;
	}
	return resp.result;
}

/* Only translate the Linux user ABI here. The guest owns the capability
 * sets, checks target PIDs and authorizes all changes to credentials.
 */
static long guest_caps(struct binding *b, struct ukn_slot *slot, unsigned int nr,
		       const unsigned long *args)
{
	struct __user_cap_header_struct __user *hdr = (void __user *)args[0];
	void __user *data = (void __user *)args[1];
	const u32 bytes = 2 * sizeof(struct __user_cap_data_struct);
	bool set = nr == __NR_capset;
	struct ukn_response resp;
	u32 version, len;
	pid_t pid;
	int err;

	if (get_user(version, &hdr->version))
		return -EFAULT;
	switch (version) {
	case _LINUX_CAPABILITY_VERSION_1:
		len = sizeof(struct __user_cap_data_struct);
		break;
	case _LINUX_CAPABILITY_VERSION_2:
	case _LINUX_CAPABILITY_VERSION_3:
		len = bytes;
		break;
	default:
		if (put_user((u32)_LINUX_CAPABILITY_VERSION_3, &hdr->version))
			return -EFAULT;
		return !set && !data ? 0 : -EINVAL;
	}
	if (!set && !data)
		return 0;
	if (get_user(pid, &hdr->pid))
		return -EFAULT;
	memcpy(slot->data, &pid, sizeof(pid));
	if (set) {
		if (copy_from_user(slot->data + sizeof(pid), data, len))
			return -EFAULT;
		memset(slot->data + sizeof(pid) + len, 0, bytes - len);
	}
	err = exchange_pull(b, UKN_SYSCALL, nr, 0, sizeof(pid) + (set ? bytes : 0), &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.result > 0 ||
	    resp.len != (!set && !resp.result ? bytes : 0))
		return -EPROTO;
	if (resp.len) {
		if (resp.arg != 1)
			return -EPROTO;
		if (copy_to_user(data, slot->data, len))
			return -EFAULT;
	}
	return resp.result;
}

static long guest_res_ids(struct binding *b, struct ukn_slot *slot, unsigned int nr,
			  const unsigned long *args)
{
	struct ukn_response resp;
	u32 ids[3];
	int err;

	err = exchange_pull(b, UKN_SYSCALL, nr, 0, 0, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.result > 0 || resp.arg ||
	    resp.len != (resp.result ? 0 : sizeof(ids)))
		return -EPROTO;
	if (resp.result)
		return resp.result;
	memcpy(ids, slot->data, sizeof(ids));
	for (int i = 0; i < ARRAY_SIZE(ids); i++)
		if (put_user(ids[i], (u32 __user *)args[i]))
			return -EFAULT;
	return 0;
}

static long guest_groups(struct binding *b, struct ukn_slot *slot,
			 unsigned int nr, const unsigned long *args)
{
	struct ukn_response resp;
	int size = (int)args[0];
	u32 bytes;
	int err;

	if (size < 0 || (u32)size > UKN_DATA_SIZE / sizeof(u32))
		return -EINVAL;
	bytes = (u32)size * sizeof(u32);
	if (nr == __NR_setgroups) {
		if (bytes && copy_from_user(slot->data, (const void __user *)args[1], bytes))
			return -EFAULT;
		err = exchange_pull(b, UKN_SYSCALL, nr, 0, bytes, &resp);
		if (err)
			return err;
		if (resp.action != UKN_RETURN || resp.len || resp.result > 0)
			return -EPROTO;
		return resp.result;
	}
	err = exchange_pull(b, UKN_SYSCALL, nr, 0, 0, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN)
		return -EPROTO;
	if (resp.result <= 0 || !size)
		return resp.len ? -EPROTO : resp.result;
	if (resp.result > size || resp.arg != 1 || resp.len != (u32)resp.result * sizeof(u32))
		return -EPROTO;
	if (copy_to_user((void __user *)args[1], slot->data, resp.len))
		return -EFAULT;
	return resp.result;
}

/* The host owns wait/kill and the guest owns the controlling terminal.
 * Keep the same process group in both after Linux validates the change.
 */
static long guest_job_control(struct binding *b, unsigned int nr)
{
	native_wrapper call = nr == __NR_setsid ? host_setsid : host_setpgid;
	struct ukn_response resp;
	long ret;
	int err;

	WRITE_ONCE(b->in_host_exec, true);
	ret = call(task_pt_regs(current));
	WRITE_ONCE(b->in_host_exec, false);
	/* The namespace init is already a session leader on the host. Its
	 * guest task still needs a session before it can acquire a PTY.
	 */
	if (ret < 0 && !(nr == __NR_setsid && ret == -EPERM && task_tgid_vnr(current) == 1))
		return ret;
	err = exchange_pull(b, UKN_SYSCALL, nr, 0, 0, &resp);
	return err == -ESHUTDOWN ? err : ret;
}

static long guest_rlimit(struct binding *b, struct ukn_slot *slot,
			 unsigned int nr, const unsigned long *args)
{
	unsigned long resource, new_rlim = 0, old_rlim;
	struct ukn_response resp;
	int err;

	if (nr == __NR_getrlimit) {
		resource = args[0];
		old_rlim = args[1];
	} else if (nr == __NR_setrlimit) {
		resource = args[0];
		new_rlim = args[1];
		old_rlim = 0;
	} else {
		if (args[0] && (pid_t)args[0] != task_tgid_vnr(current))
			return -EOPNOTSUPP;
		slot->args[0] = 0;
		resource = args[1];
		new_rlim = args[2];
		old_rlim = args[3];
	}
	if (resource >= RLIM_NLIMITS)
		return -EINVAL;
	if ((nr == __NR_getrlimit && !old_rlim) ||
	    (nr == __NR_setrlimit && !new_rlim))
		return -EFAULT;
	if (new_rlim && copy_from_user(slot->data, (void __user *)new_rlim,
				       sizeof(struct rlimit)))
		return -EFAULT;
	err = exchange_pull(b, UKN_SYSCALL, nr, 0,
			    new_rlim ? sizeof(struct rlimit) : 0, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN || resp.result > 0 ||
	    resp.len != (old_rlim && !resp.result ? sizeof(struct rlimit) : 0))
		return -EPROTO;
	if (resp.len && copy_to_user((void __user *)old_rlim, slot->data, resp.len))
		return -EFAULT;
	return resp.result;
}

static long proxy_call(struct binding *b, unsigned int nr, const unsigned long *args,
		       struct stream_io *io, struct runtime_fd *library)
{
	struct kernel_clone_args kargs;
	struct ukn_slot *slot = b->data;
	struct ukn_response resp;
	size_t copied, request_len, io_done = 0;
	long result;
	u32 type = UKN_SYSCALL, prepared = 0, in_len = 0;
	u8 req_flags = UKN_REQ_PULL;

	memcpy(slot->args, args, sizeof(slot->args));
	if (library)
		return runtime_sync_call(b, library, nr, args);
	if (exec_call(nr))
		return guest_exec(b, slot, nr, args);
	if (nr == __NR_close_range)
		return guest_close_range(b, args[0], args[1], args[2]);
	if (nr == __NR_copy_file_range)
		return guest_copy_file_range(b, slot, args);
	if (nr == __NR_sendfile)
		return guest_sendfile(b, slot, args);
	if (nr == __NR_splice)
		return guest_splice(b, slot, args);
	if (pair_call(nr))
		return guest_pair(b, slot, nr, args);
	if (socket_call(nr))
		return guest_socket(b, slot, nr, args, io);
	if (message_call(nr))
		return guest_message(b, slot, nr, args, io);
	if (wait_family(nr))
		return guest_wait(b, slot, nr, args);
	if (is_epoll_create(nr) || nr == __NR_epoll_ctl)
		return guest_epoll_control(b, slot, nr, args);
	if (is_eventfd_call(nr))
		return guest_eventfd(b, slot, nr, args);
	if (is_open_call(nr))
		return runtime_open(b, slot, nr, args);
	if (guest_path_call(b, slot, nr, args, &result))
		return result;
	if (nr == __NR_mount)
		return guest_mount(b, slot, args);
	if (nr == __NR_bpf)
		return guest_bpf(b, slot, args);
	if (nr == __NR_memfd_create) {
		struct ukn_response mresp;
		int mlen, merr;

		if (!args[0])
			return -EFAULT;
		mlen = copy_bounded_path((char *)slot->data, 256, args[0]);
		if (mlen < 0)
			return mlen;
		merr = exchange_pull(b, UKN_SYSCALL, __NR_memfd_create, 0, (u32)mlen, &mresp);
		if (merr)
			return merr;
		if (mresp.action == UKN_INSTALL_FD)
			return install_descriptor(b, __NR_memfd_create, args, NULL, NULL,
						  !!(args[1] & MFD_CLOEXEC), NULL);
		return mresp.len ? -EPROTO : mresp.result;
	}
	if (nr == __NR_sethostname)
		return guest_sethostname(b, slot, args);
	if (nr == __NR_fcntl && ((u32)args[1] == F_GETLK ||
	    (u32)args[1] == F_SETLK || (u32)args[1] == F_SETLKW))
		return guest_fcntl_lock(b, slot, args);
	if (nr == __NR_capget || nr == __NR_capset)
		return guest_caps(b, slot, nr, args);
	if (nr == __NR_getresuid || nr == __NR_getresgid)
		return guest_res_ids(b, slot, nr, args);
	if (nr == __NR_setgroups || nr == __NR_getgroups)
		return guest_groups(b, slot, nr, args);
	if (nr == __NR_setsid || nr == __NR_setpgid)
		return guest_job_control(b, nr);
	if (nr == __NR_ioctl && ifreq_command(args[1]))
		return guest_ifreq(b, slot, args);
	if (nr == __NR_ioctl && rtentry_command(args[1]))
		return guest_rtentry(b, slot, args);
	if (nr == __NR_ioctl && ioctl_input_size((u32)args[1]))
		return guest_ioctl_in(b, slot, args, ioctl_input_size((u32)args[1]));
	if (nr == __NR_ioctl && is_ukn_ioctl((u32)args[1]))
		return guest_ukn_ioctl(b, slot, args, io->placeholder);
	if (nr == __NR_mmap && !(args[3] & MAP_ANONYMOUS))
		return guest_mmap(b, args);
	if (nr == __NR_getrlimit || nr == __NR_setrlimit || nr == __NR_prlimit64)
		return guest_rlimit(b, slot, nr, args);
	if (is_clone_call(nr)) {
		result = prepare_clone(&kargs, nr, args);
	} else {
		result = prepare_stream(io, nr, args);
		if (result >= 0 && vector_call(nr)) {
			const struct iovec *iov = io->allocated ? io->allocated : io->fast;
			size_t remaining = min_t(size_t, result, UKN_DATA_SIZE);
			u32 *lengths = (u32 *)slot->data;
			unsigned int i;

			for (i = 0; i < args[2]; i++) {
				size_t piece = min_t(size_t, iov[i].iov_len, remaining);

				lengths[i] = piece;
				remaining -= piece;
			}
			in_len = args[2] * sizeof(*lengths);
		}
		if (!result && (nr == __NR_read || nr == __NR_write ||
				nr == __NR_pread64 || nr == __NR_pwrite64)) {
			prepared = prepare_resident_io(slot, args, write_call(nr));
			if (write_call(nr))
				in_len = prepared;
		}
	}
	request_len = result < 0 ? 0 : min_t(size_t, result, UKN_DATA_SIZE);
	if (!vector_call(nr))
		request_len = min_t(u64, nr == __NR_getdents64 ? (u32)args[2] : args[2],
				    UKN_DATA_SIZE);
	for (;;) {
		int err = exchange_req(b, type, nr, result, req_flags,
				       type == UKN_SYSCALL ? prepared : 0, in_len, 0, &resp);

		if (err) {
			if (io_done && (err == -EINTR || err == -ERESTARTSYS))
				return io_done;
			return err;
		}
		if (type == UKN_HOST_RESULT) {
			atomic_inc(&nr_thread_reports);
			return result;
		}
		if (resp.action == UKN_INSTALL_FD)
			return install_descriptor(b, nr, args, io->placeholder, NULL,
						  nr == __NR_pidfd_open, NULL);
		if (resp.action == UKN_CONTINUE_REPORT) {
			if (nr == __NR_close || (nr == __NR_fcntl && (u32)args[1] == F_SETFD))
				return update_fd(b, nr, args, io->placeholder, NULL);
			if (!is_clone_call(nr))
				return -EPROTO;
			result = create_task(b, &kargs, resp.arg, resp.generation, result,
					     (pid_t)resp.result);
			type = UKN_HOST_RESULT;
			req_flags = 0;
			in_len = 0;
			continue;
		}
		if (resp.action == UKN_READ_MORE) {
			size_t len;

			/* valid_transition checked the read, the previous probe
			 * and the full push. Never continue past the caller's
			 * original buffer or the Linux single-read limit.
			 */
			if (iov_iter_count(&io->iter) <= UKN_DATA_SIZE ||
			    io_done >= MAX_RW_COUNT - UKN_DATA_SIZE)
				return -EPROTO;
			copied = copy_to_iter(slot->data, UKN_DATA_SIZE, &io->iter);
			if (copied != UKN_DATA_SIZE) {
				result = -EFAULT;
				continue;
			}
			io_done += copied;
			len = min_t(size_t, UKN_DATA_SIZE, iov_iter_count(&io->iter));
			len = min_t(size_t, len, MAX_RW_COUNT - io_done);
			result = len - fault_in_iov_iter_writeable(&io->iter, len);
			continue;
		}
		if (resp.action == UKN_COPY_IN || resp.action == UKN_CHECK_OUT) {
			if (type == UKN_COPIED && (req_flags & UKN_REQ_MORE_INPUT)) {
				if (resp.action != UKN_COPY_IN || result != UKN_DATA_SIZE)
					return -EPROTO;
				io_done += UKN_DATA_SIZE;
			} else if (type != UKN_SYSCALL) {
				return -EPROTO;
			}
			if (result < 0 || !resp.len || resp.len > UKN_DATA_SIZE || resp.arg != 1 ||
			    !(resp.action == UKN_COPY_IN ? write_call(nr) : read_call(nr)) ||
			    resp.len > iov_iter_count(&io->iter))
				return -EPROTO;
			if (resp.action == UKN_COPY_IN) {
				copied = copy_from_iter(slot->data, resp.len, &io->iter);
				result = copied ? (long)copied : -EFAULT;
				req_flags = copied ? UKN_REQ_PULL : 0;
				if ((nr == __NR_write || nr == __NR_pwrite64) &&
				    copied == UKN_DATA_SIZE && iov_iter_count(&io->iter) &&
				    io_done + copied < MAX_RW_COUNT)
					req_flags |= UKN_REQ_MORE_INPUT;
				in_len = copied;
			} else {
				copied = resp.len - fault_in_iov_iter_writeable(&io->iter, resp.len);
				result = copied ? (long)copied : -EFAULT;
				req_flags = 0;
				in_len = 0;
			}
			type = UKN_COPIED;
			continue;
		}
		/* A faulted CHECK_OUT can still read EOF without touching memory. */
		if (type == UKN_SYSCALL && result < 0 && resp.result >= 0)
			return -EPROTO;
		if (read_call(nr)) {
			if (resp.action != UKN_RETURN)
				return -EPROTO;
			if (resp.result <= 0) {
				if (resp.len)
					return -EPROTO;
				return io_done ? (long)io_done : resp.result;
			}
			if (resp.arg != 1 || resp.result > request_len || resp.len > resp.result ||
			    (nr != __NR_getdents64 && resp.len != resp.result) ||
			    (prepared ? resp.len > prepared :
			     type != UKN_COPIED || result < resp.len))
				return -EPROTO;
			copied = copy_to_iter(slot->data, resp.len, &io->iter);
			if ((!vector_call(nr) && copied != resp.len) || !copied)
				return io_done ? (long)io_done : -EFAULT;
			return nr == __NR_getdents64 ? resp.result : (long)(io_done + copied);
		}
		if (resp.result >= 0) {
			unsigned int out_arg = 0;

			if (stream_output_size(nr, args, &out_arg))
				return stream_output(nr, args, slot, &resp);
		}
		if (resp.len)
			return -EPROTO;
		if (write_call(nr)) {
			if (resp.result > 0 && (prepared ? resp.result > request_len :
						type != UKN_COPIED || resp.result > request_len))
				return -EPROTO;
			if (io_done) {
				if (resp.result > 0 && resp.result > result)
					return -EPROTO;
				return io_done + max_t(long, resp.result, 0);
			}
			/* Guest Linux supports RWF_NOSIGNAL (bit 8), including
			 * on hosts whose UAPI predates that flag.
			 */
			if (resp.result == -EPIPE &&
			    !(nr == __NR_pwritev2 && (args[5] & (1U << 8))))
				send_sig(SIGPIPE, current, 0);
		}
		return resp.result;
	}
}

/* musl uses tkill. Pin the actual task across the group check and send,
 * so a concurrent exit and reuse of the numeric TID cannot redirect it.
 */
static long signal_thread(pid_t tid, int sig)
{
	struct kernel_siginfo info;
	struct task_struct *target;
	struct pid *pid;
	int err = -ESRCH;

	if (tid <= 0 || !valid_signal(sig))
		return -EINVAL;
	pid = find_get_pid(tid);
	if (!pid)
		return -ESRCH;
	target = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!target)
		return -ESRCH;
	if (same_thread_group(current, target)) {
		clear_siginfo(&info);
		info.si_signo = sig;
		info.si_code = SI_TKILL;
		info.si_pid = task_tgid_vnr(current);
		info.si_uid = from_kuid_munged(current_user_ns(), current_uid());
		err = sig ? send_sig_info(sig, &info, target) : 0;
	}
	put_task_struct(target);
	return err;
}

#include "guest_process.h"

/* Single-FD syscalls whose FD snapshot can be classified before alloc_private(). */
static bool single_fd_arg(u32 nr, const unsigned long *args, u32 *fd_out)
{
	if (nr == __NR_mmap) {
		if (args[3] & MAP_ANONYMOUS)
			return false;
		*fd_out = args[4];
		return true;
	}
	if (guest_fd_call(nr)) {
		*fd_out = args[0];
		return true;
	}
	return false;
}

/* Zero-hop local poll/ppoll for a single delegated Host session_fops FD. */
static bool poll_session_local(struct binding *b, unsigned int nr,
			       const unsigned long *args, long *result)
{
	struct pollfd __user *ufds = (struct pollfd __user *)args[0];
	struct pollfd pfd;
	struct runtime_fd *lib = NULL;
	struct file *file;
	struct session *s;
	struct timespec64 ts;
	bool timed = false;
	unsigned long jiff = 0;
	short revents = 0;
	long rc = 0;

	if (nr != __NR_ppoll
#ifdef __NR_poll
	    && nr != __NR_poll
#endif
	    )
		return false;
	if ((u32)args[1] != 1)
		return false;
	if (copy_from_user(&pfd, ufds, sizeof(pfd)))
		return false;
	if (pfd.fd < 0)
		return false;
	file = published_file(b, (unsigned int)pfd.fd, &lib);
	if (!file)
		return false;
	if (!lib || file->f_op != &session_fops) {
		fput(file);
		put_runtime_fd(lib);
		return false;
	}
	s = file->private_data;
	if (nr == __NR_ppoll) {
		if (args[3]) {
			fput(file);
			put_runtime_fd(lib);
			return false;
		}
		if (args[2]) {
			if (copy_from_user(&ts, (const void __user *)args[2], sizeof(ts))) {
				*result = -EFAULT;
				goto out;
			}
			if (!timespec64_valid(&ts)) {
				*result = -EINVAL;
				goto out;
			}
			timed = true;
			if (ts.tv_sec || ts.tv_nsec) {
				u64 ms = (u64)ts.tv_sec * MSEC_PER_SEC +
					 DIV_ROUND_UP((u32)ts.tv_nsec, NSEC_PER_MSEC);

				jiff = max_t(unsigned long, 1,
					     msecs_to_jiffies(min_t(u64, ms, UINT_MAX)));
			}
		}
	} else {
		int ms = (int)args[2];

		if (ms >= 0) {
			timed = true;
			jiff = ms ? max_t(unsigned long, 1, msecs_to_jiffies(ms)) : 0;
		}
	}

	if (task_tgid(current) != s->owner) {
		revents = POLLERR;
	} else if (!ready(s)) {
		if (!timed) {
			rc = wait_event_interruptible(s->readable, ready(s));
		} else if (jiff > 0) {
			rc = wait_event_interruptible_timeout(s->readable, ready(s), jiff);
			if (rc >= 0)
				rc = 0;
		}
	}
	if (rc == -ERESTARTSYS) {
		(void)put_user(0, &ufds[0].revents);
		*result = -EINTR;
		goto out;
	}
	if (!revents) {
		if (READ_ONCE(s->stopped))
			revents = POLLHUP;
		else if (ready(s))
			revents = (pfd.events & (POLLIN | POLLRDNORM));
	}
	*result = put_user(revents, &ufds[0].revents) ? -EFAULT : (revents ? 1 : 0);
out:
	fput(file);
	put_runtime_fd(lib);
	return true;
}

static long proxy(struct pt_regs *regs)
{
	struct stream_io io = { };
	struct runtime_fd *library = NULL;
	struct file *file = NULL;
	struct binding *b;
	unsigned long args[6];
	unsigned int nr;
	u32 fd = 0;
	long result;

	if (unlikely(regs != task_pt_regs(current)))
		return -EOPNOTSUPP;
	rcu_read_lock();
	b = lookup(current);
	rcu_read_unlock();
	if (!b)
		return -ESHUTDOWN;
	nr = syscall_get_nr(current, regs);
	syscall_get_arguments(current, regs, args);

	/* A native PID 1 tears down its entire PID namespace on exit. Give
	 * the guest a chance to flush its relay before that happens. The
	 * actual status still comes from the normal process-exit event.
	 */
	if (unlikely(nr == __NR_exit_group || nr == __NR_exit)) {
		struct ukn_response resp;

		exchange_scalar(b, UKN_SYSCALL, nr, 0, &resp);
		WRITE_ONCE(b->in_host_exec, true);
		return nr == __NR_exit_group ? host_exit_group(regs) : host_exit(regs);
	}
	if (nr == __NR_tkill) {
		result = signal_thread(args[0], args[1]);
		goto out_stop;
	}
	if (native_process_query_call(nr) &&
	    native_process_query(b, nr, args, &result))
		goto out_stop;
	if (nr == __NR_prctl && is_canonical_arch_seccomp(args)) {
		result = 0;
		goto out_stop;
	}
	if (nr == __NR_fcntl && (u32)args[1] == F_GETFD) {
		result = published_fd_flags(b, args[0]);
		goto out_stop;
	}
	if (nr == __NR_dup3 &&
	    ((u32)args[0] == (u32)args[1] || ((u32)args[2] & ~O_CLOEXEC))) {
		result = -EINVAL;
		goto out_stop;
	}
	if (poll_session_local(b, nr, args, &result))
		goto out_stop;
	if (single_fd_arg(nr, args, &fd)) {
		file = published_file(b, fd, &library);
		if (!file) {
			result = -EBADF;
			goto out_stop;
		}
		if (library) {
			if (runtime_local_call(file, nr, args, &io, &result)) {
				fput(file);
				put_runtime_fd(library);
				kfree(io.allocated);
				goto out_stop;
			}
			/* Sync operation (close/dup/F_SETFD): retain library across RPC. */
			fput(file);
		} else if (is_placeholder(b->session, file)) {
			io.placeholder = file;
		} else {
			fput(file);
			result = -EBADF;
			goto out_stop;
		}
	}

	if (unlikely(READ_ONCE(b->session->fail_alloc) == UKN_FAIL_REQUEST) &&
	    cmpxchg(&b->session->fail_alloc, UKN_FAIL_REQUEST, 0) == UKN_FAIL_REQUEST) {
		result = -ENOMEM;
		goto out_cleanup;
	}
	b->data = alloc_private(b->session);
	if (!b->data) {
		result = -ENOMEM;
		goto out_cleanup;
	}
	account_private(b->session, sizeof(*b->data));
	atomic_inc(&nr_pending_requests);
	if (nr == __NR_kill)
		result = native_process_kill(b, args);
	else
		result = proxy_call(b, nr, args, &io, library);
	b->call_id = 0;
	release_private(b);
	if (is_clone_call(nr) && result < 0)
		atomic_inc(&nr_thread_failures);
	atomic_dec(&nr_pending_requests);
out_cleanup:
	if (io.placeholder)
		fput(io.placeholder);
	put_runtime_fd(library);
	kfree(io.allocated);
out_stop:
	/* STOP wakes queue and reply waiters before signalling the process
	 * list. Do not let a woken application run in the intervening gap.
	 */
	if (b && unlikely(READ_ONCE(b->session->stopped)))
		send_sig(SIGKILL, current, 1);
	return result;
}

static bool notrace libc_call(unsigned int nr, struct pt_regs *regs)
{
	unsigned long args[6];

	switch (nr) {
	case __NR_set_tid_address:
	case __NR_set_robust_list:
	case __NR_rseq:
	case __NR_rt_sigaction:
	case __NR_rt_sigprocmask:
	case __NR_rt_sigreturn:
	case __NR_restart_syscall:
	case __NR_sigaltstack:
	case __NR_rt_sigpending:
	case __NR_rt_sigsuspend:
	case __NR_rt_sigtimedwait:
	case __NR_times:
	case __NR_getpid:
	case __NR_getrandom:
	case __NR_nanosleep:
	case __NR_sched_yield:
		return true;
	}
	syscall_get_arguments(current, regs, args);
	switch (nr) {
#ifdef CONFIG_X86_64
	case __NR_arch_prctl:
		switch ((int)args[0]) {
		case ARCH_SET_FS:
		case ARCH_GET_FS:
		case ARCH_SET_GS:
		case ARCH_GET_GS:
			return true;
		}
		return false;
#endif
	case __NR_clock_gettime:
	case __NR_clock_nanosleep:
		/* Negative IDs can encode other processes or file descriptors. */
		return (clockid_t)args[0] >= 0;
	case __NR_sched_getaffinity:
		return !(pid_t)args[0] || (pid_t)args[0] == task_pid_vnr(current) ||
		       (pid_t)args[0] == task_tgid_vnr(current);
	case __NR_tgkill:
		return (pid_t)args[0] == task_tgid_vnr(current);
	case __NR_prctl:
		return (int)args[0] == PR_GET_NO_NEW_PRIVS;
	default:
		return false;
	}
}

/* The wrapper's first argument is the syscall frame. In particular, the
 * partial register set saved by arm64 ftrace is not a syscall frame.
 */
static void notrace redirect(unsigned long ip, unsigned long parent,
			     struct ftrace_ops *ops, struct ftrace_regs *fregs)
{
	struct pt_regs *regs;
	struct binding *b;
	unsigned long args[6];
	unsigned int nr;

	rcu_read_lock();
	b = lookup(current);
	rcu_read_unlock();
	if (!b || READ_ONCE(b->state) != BIND_ACTIVE)
		return;
	if (unlikely(READ_ONCE(b->in_host_exec)))
		return;

	regs = (struct pt_regs *)ftrace_regs_get_argument(fregs, 0);
	if (unlikely(regs != task_pt_regs(current)))
		goto intercept;
	nr = syscall_get_nr(current, regs);
	if (native_process_direct(b, nr, regs) || libc_call(nr, regs))
		return;
	switch (nr) {
	case __NR_exit:
		if (atomic_read(&current->signal->live) != 1)
			return;
		fallthrough;
	case __NR_exit_group:
		if (b->pidns && task_tgid_vnr(current) == 1)
			goto intercept;
		return;
	case __NR_gettid:
	case __NR_brk:
	case __NR_mprotect:
	case __NR_munmap:
	case __NR_mremap:
	case __NR_madvise:
		return;
	case __NR_futex:
		syscall_get_arguments(current, regs, args);
		switch ((u32)args[1] & FUTEX_CMD_MASK) {
		case FUTEX_WAIT:
		case FUTEX_WAKE:
		case FUTEX_WAIT_BITSET:
		case FUTEX_WAKE_BITSET:
			return;
		case FUTEX_REQUEUE:
		case FUTEX_CMP_REQUEUE:
		case FUTEX_WAKE_OP:
			/* musl/glibc move private condvar waiters to a mutex. */
			if (args[1] & FUTEX_PRIVATE_FLAG)
				return;
			break;
		}
		break;
	case __NR_mmap:
		syscall_get_arguments(current, regs, args);
		if (args[3] & MAP_ANONYMOUS)
			return;
		break;
	}
intercept:
	ftrace_regs_set_instruction_pointer(fregs, (unsigned long)proxy);
}

static struct ftrace_ops hooks = {
	.func = redirect,
	.flags = FTRACE_OPS_FL_IPMODIFY | FTRACE_OPS_FL_RECURSION |
#ifdef CONFIG_X86_64
		 FTRACE_OPS_FL_SAVE_REGS,
#else
		 FTRACE_OPS_FL_SAVE_ARGS,
#endif
};

/* Use the target kernel's generated native table. Disabled slots already
 * return ENOSYS. On x86 some zero-argument wrappers share their address
 * with __do_sys_* and only that name is present in the ftrace catalogue.
 */
#undef __SYSCALL
#define __SYSCALL(nr, name) \
	[nr] = #name,
#define __SYSCALL_WITH_COMPAT(nr, name, ...) __SYSCALL(nr, name)
static const char *const names[] __initconst = {
#ifdef CONFIG_X86_64
#include <asm/syscalls_64.h>
#else
#include <asm/syscall_table_64.h>
#endif
};
#undef __SYSCALL_WITH_COMPAT
#undef __SYSCALL

static int __init filter_wrappers(void)
{
	unsigned int i, count = 0, aliases = 0;
	char name[KSYM_NAME_LEN];
	int err;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		if (!names[i] || !strcmp(names[i], "sys_ni_syscall"))
			continue;
		snprintf(name, sizeof(name), WRAPPER "%s", names[i]);
		err = ftrace_set_filter(&hooks, (unsigned char *)name, strlen(name), 0);
#ifdef CONFIG_X86_64
		if (err == -EINVAL) {
			snprintf(name, sizeof(name), "__do_%s", names[i]);
			err = ftrace_set_filter(&hooks, (unsigned char *)name, strlen(name), 0);
			aliases++;
		}
#endif
		if (err) {
			pr_err("cannot filter syscall %u (%s): %d\n", i, names[i], err);
			return err;
		}
		count++;
	}
	if (!count)
		return -ENOENT;
	err = register_ftrace_function(&hooks);
	if (!err)
		pr_info("registered %u syscall wrappers (%u aliases)\n", count, aliases);
	return err;
}

static struct tracepoint *exec_tp, *exit_tp, *fork_tp;
static struct proc_dir_entry *control;

static void find_tracepoint(struct tracepoint *tp, void *ignored)
{
	if (!strcmp(tp->name, "sched_process_exec"))
		exec_tp = tp;
	if (!strcmp(tp->name, "sched_process_exit"))
		exit_tp = tp;
	if (!strcmp(tp->name, "sched_process_fork"))
		fork_tp = tp;
}

/* The tracepoint gained a group_dead argument after the WSL2 6.6 kernel. */
#define exit_probe __builtin_choose_expr(\
	__same_type(typeof(&check_trace_callback_type_sched_process_exit), \
		    void (*)(typeof(&on_exit))), on_exit, on_exit_legacy)

static int __init ukn_init(void)
{
	kuid_t kuid = make_kuid(&init_user_ns, ukn_uid);
	kgid_t kgid = make_kgid(&init_user_ns, ukn_gid);
	umode_t mode = ukn_mode;
	int err;

	if (!uid_valid(kuid) || !gid_valid(kgid) ||
	    (ukn_mode & ~0666U) || (mode & 0600) != 0600)
		return -EINVAL;

	BUILD_BUG_ON(sizeof(struct ukn_slot) != UKN_SLOT_SIZE);
	BUILD_BUG_ON(sizeof(struct ukn_request) != 56);
	BUILD_BUG_ON(sizeof(struct ukn_response) != 40);
	BUILD_BUG_ON(sizeof(struct ukn_config) != 16);
	BUILD_BUG_ON(sizeof(struct ukn_transfer) != 56);
	BUILD_BUG_ON(sizeof(struct ukn_exec) != 72);
	BUILD_BUG_ON(sizeof(struct ukn_exec_input) != 40);
	BUILD_BUG_ON(sizeof(struct ukn_stage_exec) != 48);
	BUILD_BUG_ON(sizeof(struct ukn_provide_exec) != 32);
	BUILD_BUG_ON(sizeof(struct ukn_exchange) != 144);
	BUILD_BUG_ON(sizeof(struct ukn_bind) != 16);
	BUILD_BUG_ON(sizeof(struct ukn_signal) != 24);
	BUILD_BUG_ON(sizeof(struct ukn_sock) != 132);
	BUILD_BUG_ON(sizeof(struct ukn_wait) != 24);
	BUILD_BUG_ON(offsetof(struct ukn_slot, msg.control) != 232);
	BUILD_BUG_ON(offsetof(struct ukn_slot, reserved) != 2280);
	BUILD_BUG_ON(offsetof(struct ukn_slot, config) != 48);
	BUILD_BUG_ON(offsetof(struct ukn_slot, data) != PAGE_SIZE);
	BUILD_BUG_ON(PAGE_SIZE != UKN_PAGE_SIZE);
	BUILD_BUG_ON(sizeof(struct stat) != (IS_ENABLED(CONFIG_X86_64) ? 144 : 128));
	BUILD_BUG_ON(sizeof(struct termios) != 36 || sizeof(struct winsize) != 8);
	BUILD_BUG_ON(sizeof(struct session) > PAGE_SIZE);
	BUILD_BUG_ON(UKN_MAX_CPUS > BITS_PER_LONG);
	check_trace_callback_type_sched_process_exec(on_exec);
	check_trace_callback_type_sched_process_exit(exit_probe);
	check_trace_callback_type_sched_process_fork(on_fork);
	for_each_kernel_tracepoint(find_tracepoint, NULL);
	if (!exec_tp || !exit_tp || !fork_tp)
		return -ENOENT;
	err = init_host_clone();
	if (err) {
		pr_err("cannot verify kernel_clone: %d\n", err);
		return err;
	}
	err = find_wrapper(WRAPPER "sys_setns", &host_setns);
	if (err) {
		pr_err("cannot verify sys_setns wrapper: %d\n", err);
		return err;
	}
	err = find_wrapper(WRAPPER "sys_setsid", &host_setsid);
#ifdef CONFIG_X86_64
	if (err)
		err = find_wrapper("__do_sys_setsid", &host_setsid);
#endif
	if (err) {
		pr_err("cannot verify sys_setsid wrapper: %d\n", err);
		return err;
	}
	err = find_wrapper(WRAPPER "sys_setpgid", &host_setpgid);
	if (err) {
		pr_err("cannot verify sys_setpgid wrapper: %d\n", err);
		return err;
	}
	err = find_wrapper(WRAPPER "sys_exit", &host_exit);
	if (!err)
		err = find_wrapper(WRAPPER "sys_exit_group", &host_exit_group);
	if (err) {
		pr_err("cannot verify exit wrappers: %d\n", err);
		return err;
	}
	err = init_guest_signal();
	if (err) {
		pr_err("cannot verify kill_pid_info: %d\n", err);
		return err;
	}
	err = init_host_exec();
	if (err)
		pr_warn("cannot verify sys_execveat (%d), native re-exec disabled\n", err);
	err = init_guest_map_fs();
	if (err)
		return err;
	ring_wq = alloc_workqueue("unkernel-ring", WQ_UNBOUND, 1);
	if (!ring_wq) {
		exit_guest_map_fs();
		exit_builtin_waiter();
		return -ENOMEM;
	}
	pidns_wq = alloc_workqueue("unkernel-pidns", WQ_UNBOUND, 0);
	if (!pidns_wq) {
		destroy_workqueue(ring_wq);
		exit_guest_map_fs();
		exit_builtin_waiter();
		return -ENOMEM;
	}
	err = filter_wrappers();
	if (err)
		goto free_filter;
	err = tracepoint_probe_register(exec_tp, on_exec, NULL);
	if (err)
		goto unhook;
	err = tracepoint_probe_register(exit_tp, exit_probe, NULL);
	if (err)
		goto drop_exec;
	err = tracepoint_probe_register(fork_tp, on_fork, NULL);
	if (err)
		goto drop_exit;
	control = proc_create("unkernel", mode, NULL, &control_ops);
	if (control) {
		proc_set_user(control, kuid, kgid);
		return 0;
	}
	err = -ENOMEM;
	tracepoint_probe_unregister(fork_tp, on_fork, NULL);
drop_exit:
	tracepoint_probe_unregister(exit_tp, exit_probe, NULL);
drop_exec:
	tracepoint_probe_unregister(exec_tp, on_exec, NULL);
	tracepoint_synchronize_unregister();
unhook:
	unregister_ftrace_function(&hooks);
free_filter:
	ftrace_free_filter(&hooks);
	destroy_workqueue(pidns_wq);
	destroy_workqueue(ring_wq);
	exit_guest_map_fs();
	exit_builtin_waiter();
	return err;
}

static void __exit ukn_exit(void)
{
	proc_remove(control);
	tracepoint_probe_unregister(fork_tp, on_fork, NULL);
	tracepoint_probe_unregister(exit_tp, exit_probe, NULL);
	tracepoint_probe_unregister(exec_tp, on_exec, NULL);
	tracepoint_synchronize_unregister();
	unregister_ftrace_function(&hooks);
	ftrace_free_filter(&hooks);
	destroy_workqueue(pidns_wq);
	destroy_workqueue(ring_wq);
	exit_guest_map_fs();
	exit_builtin_waiter();
}

module_init(ukn_init);
module_exit(ukn_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("unkernel native Linux task transport");
