/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_TRANSPORT_H
#define UKN_GUEST_TRANSPORT_H

static void record_peak(atomic64_t *peak, s64 value)
{
	s64 old = atomic64_read(peak);

	while (old < value && !atomic64_try_cmpxchg(peak, &old, value))
		;
}

static void account_private(struct session *s, size_t bytes)
{
	record_peak(&s->peak_private_bytes, atomic64_add_return(bytes, &s->private_bytes));
	record_peak(&nr_peak_private_bytes, atomic64_add_return(bytes, &nr_private_bytes));
}

static void unaccount_private(struct session *s, size_t bytes)
{
	atomic64_sub(bytes, &s->private_bytes);
	atomic64_sub(bytes, &nr_private_bytes);
}

/* The session lock protects a small LIFO of idle frames. Allocation
 * never waits for another caller to release a frame. Callers always
 * initialize [0, input_len) before publishing, so only the 4 KiB header
 * needs zeroing here.
 */
static struct ukn_slot *alloc_private(struct session *s)
{
	union private_frame *frame;

	spin_lock(&s->lock);
	frame = s->cached ? s->cache[--s->cached] : NULL;
	if (frame)
		atomic64_sub(sizeof(*frame), &nr_cached_bytes);
	spin_unlock(&s->lock);
	if (!frame)
		frame = kvmalloc(sizeof(*frame), GFP_KERNEL);
	if (frame)
		memset(frame, 0, offsetof(struct ukn_slot, reserved));
	return frame ? &frame->slot : NULL;
}

static bool cache_private(struct session *s, struct ukn_slot *data)
{
	lockdep_assert_held(&s->lock);
	if (s->cached == ARRAY_SIZE(s->cache))
		return false;
	s->cache[s->cached++] = container_of(data, union private_frame, slot);
	atomic64_add(sizeof(*data), &nr_cached_bytes);
	unaccount_private(s, sizeof(*data));
	return true;
}

static void free_private(struct session *s, struct ukn_slot *data)
{
	if (data) {
		bool cached;

		spin_lock(&s->lock);
		cached = cache_private(s, data);
		spin_unlock(&s->lock);
		if (!cached) {
			unaccount_private(s, sizeof(*data));
			kvfree(data);
		}
	}
}

static void release_private(struct binding *b)
{
	free_private(b->session, b->data);
	b->data = NULL;
}

/* A closed index retains only its last generation. In particular, a
 * delayed launcher cannot bind over a later occupant that already exited.
 * All membership changes and lookups are serialized by the session lock.
 */
static struct binding *bound_slot(struct session *s, u32 slot)
{
	void *entry = xa_load(&s->bound, slot);

	return xa_is_value(entry) ? NULL : entry;
}

static int reserve_binding(struct binding *b)
{
	struct session *s = b->session;
	void *old;

	if (s->stopped)
		return -ESHUTDOWN;
	if (b->slot >= s->task_limit)
		return -EAGAIN;
	if (!b->generation)
		return -EINVAL;
	old = xa_load(&s->bound, b->slot);
	if (old && !xa_is_value(old))
		return -EAGAIN;
	if (old && xa_to_value(old) >= b->generation)
		return -ESTALE;
	if (!quota_take(s->root))
		return -EAGAIN;
	old = xa_store(&s->bound, b->slot, b, GFP_NOWAIT);
	if (xa_is_err(old)) {
		quota_put(s->root);
		return xa_err(old);
	}
	if (unlikely(READ_ONCE(s->fail_alloc) == UKN_FAIL_BIND)) {
		/* Fail after reserving the index, before any externally
		 * visible activation. The original token remains usable.
		 */
		xa_store(&s->bound, b->slot, old, GFP_NOWAIT);
		quota_put(s->root);
		WRITE_ONCE(s->fail_alloc, 0);
		return -ENOMEM;
	}
	list_add_tail(&b->member, &s->members);
	s->member_count++;
	return 0;
}

static void release_binding(struct binding *b)
{
	if (refcount_dec_and_test(&b->refs))
		kfree_rcu(b, rcu);
}

static void release_index(struct binding *b)
{
	/* Replacing an existing index with a value cannot allocate. */
	xa_store(&b->session->bound, b->slot, xa_mk_value(b->generation), GFP_NOWAIT);
	list_del(&b->member);
	b->session->member_count--;
	quota_put(b->session->root);
}

static void queue_event(struct session *s, struct native_event *event, bool ordinary)
{
	if (ordinary) {
		list_add_tail(&event->link, &s->ordinary);
		s->queued++;
		atomic_inc(&nr_queued_requests);
	} else {
		list_add_tail(&event->link, &s->control);
		s->controls++;
		atomic_inc(&nr_queued_controls);
	}
}

static void return_space(struct session *s, bool ordinary)
{
	if (ordinary) {
		s->queued--;
		atomic_dec(&nr_queued_requests);
		/* One ordinary credit became available. STOP wakes everyone. */
		wake_up(&s->space);
	} else {
		s->controls--;
		atomic_dec(&nr_queued_controls);
	}
}

static void withdraw(struct session *s, struct native_event *event, bool ordinary)
{
	if (!list_empty(&event->link)) {
		list_del_init(&event->link);
		return_space(s, ordinary);
	}
}

static u64 publish_locked(struct binding *b, u32 type, u32 nr, s64 result,
			  u8 req_flags, u32 prepared, u32 input_len, u64 map_id)
{
	struct session *s = b->session;
	struct native_event *event;
	bool ordinary = false;
	u64 id, call = 0;

	if (s->stopped)
		return 0;
	id = atomic64_inc_return(&next_id);
	switch (type) {
	case UKN_EXEC:
	case UKN_CREATE_TASK:
		event = &b->start;
		break;
	case UKN_EXIT:
		event = &b->exit;
		break;
	case UKN_CANCEL_SYSCALL:
		/* Cancellation can arrive before the reader takes a request.
		 * Move both records through the control path in causal order.
		 */
		if (!list_empty(&b->request.link) && b->req_ordinary) {
			withdraw(s, &b->request, true);
			b->req_ordinary = false;
			queue_event(s, &b->request, false);
		}
		event = &b->cancel;
		call = b->call_id;
		break;
	default:
		event = &b->request;
		if (type == UKN_SYSCALL || (!b->call_id && type != UKN_FAULT))
			b->call_id = id;
		call = b->call_id ?: id;
		ordinary = type == UKN_SYSCALL;
		b->req_ordinary = ordinary;
		b->req_state = UKN_REQ_QUEUED;
		break;
	}
	event->req = (struct ukn_request) {
		.id = id, .task = b->task, .call_id = call,
		.slot = b->slot, .generation = b->generation,
		.result = result, .type = type, .arch = APP_ARCH,
		.flags = req_flags, .nr = nr,
	};
	if (type == UKN_FAULT) {
		event->req.map_id = map_id;
	} else {
		event->req.prepared = prepared;
		event->req.input_len = input_len;
	}
	queue_event(s, event, ordinary);
	return id;
}

static void finish_pending(struct binding *b)
{
	if (b->req_state == UKN_REQ_AWAITING)
		atomic_dec(&nr_awaiting_replies);
	WRITE_ONCE(b->req_state, UKN_REQ_IDLE);
}

/* Only the reader takes a descriptor, then copies its snapshot without
 * the spinlock. Keep the snapshot and queue credit across a user fault.
 */
static bool ready(struct session *s)
{
	return READ_ONCE(s->stopped) || READ_ONCE(s->peek.id) || READ_ONCE(s->controls) ||
	       (READ_ONCE(s->queued) && !READ_ONCE(s->paused));
}

static bool peek_event(struct session *s)
{
	struct native_event *event;
	bool regular;

	if (s->peek.id)
		return true;
	regular = !list_empty(&s->ordinary) && !READ_ONCE(s->paused);
	if (!list_empty(&s->control) && (!regular || s->last_ordinary))
		regular = false;
	if (regular) {
		struct binding *b;

		event = list_first_entry(&s->ordinary, struct native_event, link);
		b = container_of(event, struct binding, request);
		/* Activation must precede the task's first syscall. */
		if (!list_empty(&b->start.link))
			regular = false;
		/* Deliver already queued EXIT events before confirming that
		 * the Host thread group is private. Later events need not wait.
		 */
		if (event->req.type == UKN_HOST_RESULT && exec_call(event->req.nr) &&
		    !event->req.result && b->exec_total &&
		    !list_empty(&s->control) &&
		    list_first_entry(&s->control, struct native_event, link)->req.id < event->req.id)
			regular = false;
	}
	if (!regular && list_empty(&s->control))
		return false;
	event = list_first_entry(regular ? &s->ordinary : &s->control, struct native_event, link);
	s->peek = event->req;
	s->last_ordinary = regular;
	list_del_init(&event->link);
	if (event->req.type == UKN_DROP_MAP)
		free_mapping(container_of(event, struct guest_mapping, event));
	return true;
}

static void take_event(struct session *s)
{
	struct ukn_request *req = &s->peek;
	struct binding *b = bound_slot(s, req->slot);

	return_space(s, s->last_ordinary);
	if (req->type == UKN_DROP_MAP) {
		atomic_inc(&nr_guest_drops);
	} else if (b && b->task == req->task && b->generation == req->generation) {
		if (req->type == UKN_EXIT) {
			release_index(b);
			release_binding(b);
		} else if (b->state == BIND_ACTIVE && b->req_state == UKN_REQ_QUEUED &&
			   b->request.req.id == req->id) {
			b->xfer_phase = XFER_NONE;
			b->pull_mask = 0;
			b->push_mask = 0;
			b->pushed_len = 0;
			b->req_state = UKN_REQ_AWAITING;
			atomic_inc(&nr_awaiting_replies);
		}
	}
	req->id = 0;
}

static void stop_session(struct session *s)
{
	struct binding *b, *next;
	struct native_event *event, *tmp;
	struct pid *batch[64];
	unsigned int count, i;
	bool more;

	spin_lock(&s->lock);
	if (s->stopped) {
		spin_unlock(&s->lock);
		return;
	}
	s->stopped = true;
	list_splice_init(&s->ordinary, &s->control);
	list_for_each_entry_safe(event, tmp, &s->control, link) {
		list_del_init(&event->link);
		if (event->req.type == UKN_DROP_MAP)
			free_mapping(container_of(event, struct guest_mapping, event));
	}
	atomic_sub(s->queued, &nr_queued_requests);
	atomic_sub(s->controls, &nr_queued_controls);
	s->peek.id = 0;
	s->queued = 0;
	s->controls = 0;

	do {
		count = 0;
		more = false;
		list_for_each_entry_safe(b, next, &s->members, member) {
			if (b->state == BIND_EXIT_PENDING) {
				release_index(b);
				release_binding(b);
				continue;
			}
			if (b->stopping)
				continue;
			if (count == ARRAY_SIZE(batch)) {
				more = true;
				break;
			}
			b->stopping = true;
			wake_up_all(&b->replied);
			/* A reservation with no TGID is handled in on_fork. */
			if (!b->tgid)
				continue;
			for (i = 0; i < count; i++)
				if (batch[i] == b->tgid)
					break;
			if (i == count)
				batch[count++] = get_pid(b->tgid);
		}
		spin_unlock(&s->lock);
		for (i = 0; i < count; i++) {
			kill_pid(batch[i], SIGKILL, 1);
			put_pid(batch[i]);
		}
		if (more) {
			cond_resched();
			spin_lock(&s->lock);
		}
	} while (more);
	if (smp_load_acquire(&s->ring_enabled))
		WRITE_ONCE(s->ring_ctrl->flags, UKN_RING_F_STOPPED);
	wake_up_all(&s->vcpu_wq);
	wake_up_all(&s->readable);
	wake_up_all(&s->space);
	stop_session_pidns(s);
	cancel_session_spawn_works(s, s->is_root);
	if (s->is_root && s->root) {
		struct session *child;

		for (;;) {
			struct session *target = NULL;
			unsigned long flags;

			spin_lock_irqsave(&s->root->spawn_lock, flags);
			list_for_each_entry(child, &s->root->sessions, root_link) {
				if (child != s && !READ_ONCE(child->stopped) &&
				    kref_get_unless_zero(&child->refs)) {
					target = child;
					break;
				}
			}
			spin_unlock_irqrestore(&s->root->spawn_lock, flags);
			if (!target)
				break;
			stop_session(target);
			kref_put(&target->refs, free_session);
		}
	}
}

static bool input_consumed(const struct ukn_request *req)
{
	if (req->type == UKN_FAULT || (req->flags & UKN_REQ_MORE_INPUT))
		return false;
	return (req->type == UKN_COPIED && (write_call(req->nr) || req->nr == __NR_sendto)) ||
	       (req->prepared && (write_call(req->nr) || req->nr == __NR_sendto));
}

static bool push_allowed(const struct ukn_request *req)
{
	if (req->type == UKN_FAULT)
		return true;
	if (input_consumed(req) || is_open_call(req->nr))
		return false;
	switch (req->type) {
	case UKN_SYSCALL:
		return !exec_call(req->nr) && !is_clone_call(req->nr) && !pair_call(req->nr);
	case UKN_COPIED:
		return read_call(req->nr) || req->nr == __NR_recvfrom;
	case UKN_HOST_RESULT:
		if (is_accept_call(req->nr))
			return req->result >= 0;
		if (message_call(req->nr))
			return (req->flags & UKN_REQ_PULL) || req->nr == __NR_recvmmsg;
		return false;
	default:
		return false;
	}
}

#define XFER_PART_META 1U
#define XFER_PART_DATA 2U

static u8 transfer_pull_required(const struct ukn_request *req)
{
	if (req->type == UKN_COPIED)
		return req->input_len ? XFER_PART_DATA : XFER_PART_META;
	return XFER_PART_META | (req->input_len ? XFER_PART_DATA : 0);
}

static int prepare_transfer(struct binding *b, const struct ukn_transfer *x,
			    size_t *meta_out, u8 *part_out, u32 *data_len_out)
{
	const struct ukn_request *req;
	bool pull = x->direction == UKN_PULL;
	size_t meta = 0;
	u8 part = 0;
	u32 data_len = 0;

	if (!b || b->state != BIND_ACTIVE || b->req_state != UKN_REQ_AWAITING)
		return -ENOENT;
	req = &b->request.req;
	if (!req->id || req->id != x->id || req->task != x->task ||
	    req->generation != x->generation || req->call_id != x->call_id)
		return -ENOENT;
	if (b->transferring)
		return -EBUSY;
	if (req->type != UKN_FAULT)
		meta = ukn_metadata_size(req);
	if (pull) {
		if (!(req->flags & UKN_REQ_PULL))
			return -EPROTO;
		if (!b->data)
			return -ENOENT;
		if (x->offset == 0 && x->len == meta) {
			part = XFER_PART_META;
		} else if (x->offset == UKN_PAGE_SIZE && x->len == req->input_len) {
			part = XFER_PART_DATA;
			data_len = x->len;
		} else if (x->offset == 0 && x->len >= UKN_PAGE_SIZE &&
			   x->len - UKN_PAGE_SIZE == req->input_len) {
			part = XFER_PART_META | XFER_PART_DATA;
			data_len = req->input_len;
		} else {
			return -EINVAL;
		}
		if (b->pull_mask & part)
			return -EALREADY;
	} else {
		if ((req->flags & UKN_REQ_PULL) && b->xfer_phase == XFER_NONE)
			return -EPROTO;
		if (!push_allowed(req))
			return -EPROTO;
		if (req->type == UKN_FAULT) {
			if (!b->fault || x->offset != UKN_PAGE_SIZE || x->len != UKN_PAGE_SIZE)
				return -EINVAL;
			part = XFER_PART_DATA;
			data_len = UKN_PAGE_SIZE;
		} else {
			if (!b->data)
				return -ENOENT;
			if (x->offset == 0 && x->len == meta) {
				part = XFER_PART_META;
			} else if (x->offset == UKN_PAGE_SIZE) {
				if (req->prepared && x->len > req->prepared)
					return -EINVAL;
				part = XFER_PART_DATA;
				data_len = x->len;
			} else if (x->offset == 0 && x->len >= UKN_PAGE_SIZE) {
				data_len = x->len - UKN_PAGE_SIZE;
				if (req->prepared && data_len > req->prepared)
					return -EINVAL;
				part = XFER_PART_META | XFER_PART_DATA;
			} else {
				return -EINVAL;
			}
		}
		if (b->push_mask & part)
			return -EALREADY;
	}
	b->transferring = true;
	*meta_out = meta;
	*part_out = part;
	*data_len_out = data_len;
	return 0;
}

static long copy_transfer_user(struct binding *b, const struct ukn_transfer *x,
			       size_t meta, u8 part, u32 data_len, size_t *bytes_out)
{
	void __user *uaddr = (void __user *)(unsigned long)x->addr;
	size_t bytes = 0;

	if (b->fault) {
		if (copy_from_user(page_address(b->fault), uaddr, UKN_PAGE_SIZE))
			return -EFAULT;
		*bytes_out = UKN_PAGE_SIZE;
		return 0;
	}
	if (x->direction == UKN_PULL) {
		if (part & XFER_PART_META) {
			if (copy_to_user(uaddr, b->data, meta))
				return -EFAULT;
			bytes += meta;
		}
		if (part & XFER_PART_DATA) {
			void __user *udata = (part & XFER_PART_META) ? uaddr + UKN_PAGE_SIZE : uaddr;

			if (data_len && copy_to_user(udata, b->data->data, data_len))
				return -EFAULT;
			bytes += data_len;
		}
	} else {
		if (part & XFER_PART_META) {
			if (copy_from_user(b->data, uaddr, meta))
				return -EFAULT;
			bytes += meta;
		}
		if (part & XFER_PART_DATA) {
			void __user *udata = (part & XFER_PART_META) ? uaddr + UKN_PAGE_SIZE : uaddr;

			if (data_len && copy_from_user(b->data->data, udata, data_len))
				return -EFAULT;
			bytes += data_len;
		}
	}
	*bytes_out = bytes;
	return 0;
}

/* Direct copy between kernel private storage and the session owner's user
 * buffer. The caller of exchange() keeps b->data / b->fault live while
 * b->transferring is set, even if stop or a fatal signal races with us.
 */
static int transfer_user(struct session *s, const struct ukn_transfer __user *arg)
{
	struct ukn_transfer x;
	struct binding *b;
	size_t meta = 0, bytes = 0;
	u8 part = 0;
	u32 data_len = 0;
	u64 started;
	int err;

	if (copy_from_user(&x, arg, sizeof(x)))
		return -EFAULT;
	if (x.reserved || x.slot >= s->task_limit || x.len > UKN_DATA_SIZE ||
	    x.offset > UKN_SLOT_SIZE || x.len > UKN_SLOT_SIZE - x.offset ||
	    (x.direction != UKN_PULL && x.direction != UKN_PUSH) ||
	    (x.len && !x.addr))
		return -EINVAL;
	started = ktime_get_ns();
	atomic_inc(&nr_active_windows);
	spin_lock(&s->lock);
	b = bound_slot(s, x.slot);
	err = s->stopped ? -ESHUTDOWN : prepare_transfer(b, &x, &meta, &part, &data_len);
	spin_unlock(&s->lock);
	if (err)
		goto out;

	err = copy_transfer_user(b, &x, meta, part, data_len, &bytes);
	if (!err) {
		atomic64_add(bytes, &nr_transfer_bytes);
		atomic64_inc(&nr_transfers);
	}
	spin_lock(&s->lock);
	if (!err) {
		if (x.direction == UKN_PULL) {
			u8 req_pull = transfer_pull_required(&b->request.req);

			b->pull_mask |= part;
			if ((b->pull_mask & req_pull) == req_pull)
				b->xfer_phase = XFER_PULLED;
		} else {
			b->push_mask |= part;
			b->xfer_phase = XFER_PUSHED;
			if (part & XFER_PART_DATA)
				b->pushed_len = data_len;
		}
	}
	/* Finish all accesses before a cancelled caller releases its pages. */
	smp_store_release(&b->transferring, false);
	if (s->stopped || b->req_state != UKN_REQ_AWAITING || b->request.req.id != x.id) {
		if (!err)
			err = s->stopped ? -ESHUTDOWN : -ENOENT;
		wake_up_all(&b->replied);
	} else if (!err && x.direction == UKN_PULL &&
		   b->xfer_phase == XFER_PULLED &&
		   input_consumed(&b->request.req)) {
		/* No more copies are legal for a scalar write or sendto. Hand
		 * the frame back directly if possible. Only the caller may free
		 * excess vmalloc frames outside the synchronous transfer.
		 */
		if (cache_private(s, b->data)) {
			b->data = NULL;
		} else {
			WRITE_ONCE(b->consumed, true);
			wake_up_all(&b->replied);
		}
	}
	spin_unlock(&s->lock);
out:
	atomic_dec(&nr_active_windows);
	record_peak(&nr_longest_transfer_ns, ktime_get_ns() - started);
	return err;
}

#endif
