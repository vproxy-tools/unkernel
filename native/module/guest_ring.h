/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UKN_GUEST_RING_H
#define UKN_GUEST_RING_H

#define UKN_RSLOT_ABANDONED ((struct binding *)1UL)

static void ring_free_work_fn(struct work_struct *work)
{
	struct session *s = container_of(work, struct session, ring_free_work);

	if (s->ring_kaddr) {
		vunmap(s->ring_kaddr);
		s->ring_kaddr = NULL;
	}
	if (s->ring_pages) {
		unpin_user_pages(s->ring_pages, s->ring_nr_pages);
		kvfree(s->ring_pages);
		s->ring_pages = NULL;
	}
	if (s->irq_kaddr) {
		vunmap(s->irq_kaddr);
		s->irq_kaddr = NULL;
	}
	if (s->irq_page) {
		unpin_user_page(s->irq_page);
		s->irq_page = NULL;
	}
	atomic_dec(&nr_sessions);
	kvfree_rcu(s, rcu);
}

static int register_ring(struct session *s, const struct ukn_ring_config __user *uarg)
{
	struct ukn_ring_config cfg;
	unsigned long nr_pages;
	struct page **pages = NULL;
	struct page *irq_page = NULL;
	void *ring_kaddr = NULL, *irq_kaddr = NULL;
	long pinned;
	int err = 0;

	BUILD_BUG_ON(sizeof(struct ukn_ring_slot_meta) != 128);
	BUILD_BUG_ON(sizeof(struct ukn_ring_ctrl) > UKN_PAGE_SIZE);

	if (copy_from_user(&cfg, uarg, sizeof(cfg)))
		return -EFAULT;
	if (cfg.flags || !cfg.irq_mask ||
	    (cfg.ring_addr & (PAGE_SIZE - 1)) ||
	    cfg.ring_bytes != UKN_RING_TOTAL_SIZE ||
	    (cfg.irq_word_addr & 3ULL))
		return -EINVAL;

	nr_pages = UKN_RING_TOTAL_SIZE >> PAGE_SHIFT;
	pages = kvmalloc_array(nr_pages, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return -ENOMEM;

	pinned = pin_user_pages_fast(cfg.ring_addr, nr_pages,
				     FOLL_WRITE | FOLL_LONGTERM, pages);
	if (pinned != (long)nr_pages) {
		if (pinned > 0)
			unpin_user_pages(pages, pinned);
		kvfree(pages);
		return pinned < 0 ? (int)pinned : -EFAULT;
	}
	ring_kaddr = vmap(pages, nr_pages, VM_MAP, PAGE_KERNEL);
	if (!ring_kaddr) {
		err = -ENOMEM;
		goto err_ring;
	}

	pinned = pin_user_pages_fast(cfg.irq_word_addr & PAGE_MASK, 1,
				     FOLL_WRITE | FOLL_LONGTERM, &irq_page);
	if (pinned != 1) {
		err = pinned < 0 ? (int)pinned : -EFAULT;
		goto err_ring;
	}
	irq_kaddr = vmap(&irq_page, 1, VM_MAP, PAGE_KERNEL);
	if (!irq_kaddr) {
		err = -ENOMEM;
		goto err_irq;
	}

	spin_lock(&s->lock);
	if (s->stopped || s->ring_enabled) {
		err = s->stopped ? -ESHUTDOWN : -EBUSY;
		spin_unlock(&s->lock);
		goto err_irq;
	}
	s->ring_pages = pages;
	s->ring_nr_pages = nr_pages;
	s->ring_kaddr = ring_kaddr;
	s->ring_ctrl = (struct ukn_ring_ctrl *)ring_kaddr;
	s->ring_slots = (struct ukn_slot *)((u8 *)ring_kaddr + UKN_PAGE_SIZE);
	s->irq_page = irq_page;
	s->irq_kaddr = irq_kaddr;
	s->irq_word = (u32 *)((u8 *)irq_kaddr + offset_in_page(cfg.irq_word_addr));
	s->irq_mask = cfg.irq_mask;
	s->ring_ctrl->version = UKN_RING_VERSION;
	smp_store_release(&s->ring_enabled, true);
	spin_unlock(&s->lock);
	return 0;

err_irq:
	if (irq_kaddr)
		vunmap(irq_kaddr);
	if (irq_page)
		unpin_user_page(irq_page);
err_ring:
	if (ring_kaddr)
		vunmap(ring_kaddr);
	unpin_user_pages(pages, nr_pages);
	kvfree(pages);
	return err;
}

static inline bool ring_vcpu_ready(struct session *s, u32 *out_flags)
{
	u32 f = 0;

	if (READ_ONCE(s->stopped))
		f |= UKN_RWAIT_STOPPED;
	if (smp_load_acquire(&s->ring_ctrl->sq_head) != smp_load_acquire(&s->ring_ctrl->sq_tail))
		f |= UKN_RWAIT_RING_SQ;
	if (smp_load_acquire(s->irq_word) != 0)
		f |= UKN_RWAIT_IRQ;
	if (out_flags)
		*out_flags = f;
	return f != 0;
}

static int ring_wait_vcpu(struct session *s, struct ukn_ring_wait __user *uarg)
{
	struct ukn_ring_wait rw;
	u32 out = 0;
	int err = 0;

	if (!smp_load_acquire(&s->ring_enabled))
		return -ENODEV;
	if (copy_from_user(&rw, uarg, sizeof(rw)))
		return -EFAULT;
	if (rw.reserved)
		return -EINVAL;

	if (!ring_vcpu_ready(s, &out) && rw.timeout_ns != 0) {
		if (rw.timeout_ns < 0) {
			err = wait_event_interruptible(s->vcpu_wq, ring_vcpu_ready(s, &out));
		} else {
			DEFINE_WAIT(wait);
			ktime_t expires = ktime_add_ns(ktime_get(), rw.timeout_ns);

			for (;;) {
				prepare_to_wait(&s->vcpu_wq, &wait, TASK_INTERRUPTIBLE);
				if (ring_vcpu_ready(s, &out))
					break;
				if (signal_pending(current)) {
					err = -ERESTARTSYS;
					break;
				}
				if (!schedule_hrtimeout(&expires, HRTIMER_MODE_ABS))
					break;
			}
			finish_wait(&s->vcpu_wq, &wait);
		}
		ring_vcpu_ready(s, &out);
	}
	rw.out_flags = out;
	if (err)
		return err;
	return copy_to_user(uarg, &rw, sizeof(rw)) ? -EFAULT : 0;
}

static int ring_commit_slot(struct session *s, u32 slot_idx)
{
	struct binding *b;

	if (!smp_load_acquire(&s->ring_enabled))
		return -ENODEV;
	if (slot_idx >= UKN_RING_SLOTS)
		return -EINVAL;

	spin_lock(&s->lock);
	b = s->ring_slot_owner[slot_idx];
	if (b && b != UKN_RSLOT_ABANDONED)
		wake_up_all(&b->replied);
	spin_unlock(&s->lock);
	return 0;
}

/* Allocate a ring slot while holding s->lock. Reclaims abandoned slots once
 * Guest has marked them REPLY_READY. Returns slot index [0..UKN_RING_SLOTS-1]
 * or -1 if none free.
 */
static int ring_alloc_slot_locked(struct session *s, struct binding *b)
{
	struct ukn_ring_ctrl *ctrl = s->ring_ctrl;
	unsigned int i;

	for (i = 0; i < UKN_RING_SLOTS; i++) {
		struct binding *owner = s->ring_slot_owner[i];

		if (owner == UKN_RSLOT_ABANDONED &&
		    smp_load_acquire(&ctrl->slots[i].state) == UKN_RSLOT_REPLY_READY) {
			WRITE_ONCE(ctrl->slots[i].state, UKN_RSLOT_FREE);
			s->ring_slot_owner[i] = NULL;
			owner = NULL;
		}
		if (!owner && READ_ONCE(ctrl->slots[i].state) == UKN_RSLOT_FREE) {
			s->ring_slot_owner[i] = b;
			b->ring_slot = (s8)i;
			return (int)i;
		}
	}
	return -1;
}

static bool ring_reply_ready(struct session *s, int k)
{
	return READ_ONCE(s->stopped) ||
	       smp_load_acquire(&s->ring_ctrl->slots[k].state) == UKN_RSLOT_REPLY_READY;
}

static bool ring_eligible(u32 type, u32 nr)
{
	return type == UKN_SYSCALL &&
	       !is_open_call(nr) && !exec_call(nr) && !is_clone_call(nr) &&
	       !pair_call(nr) && !message_call(nr);
}

/* Direct shared-ring submission & reply path (Stage 2).
 * Returns 1 if handled (with *err_out set), or 0 to fall back to legacy path.
 */
static int ring_exchange_req(struct binding *b, u32 type, u32 nr, s64 result,
			     u8 req_flags, u32 prepared, u32 input_len,
			     struct ukn_response *resp, int *err_out)
{
	struct session *s = b->session;
	struct ukn_ring_ctrl *ctrl;
	struct ukn_ring_slot_meta *m;
	struct ukn_slot *rslot;
	struct ukn_request req;
	struct ukn_response r;
	bool interruptible, cancelled = false;
	size_t meta = 0;
	u32 pull_off = 0, pull_len = 0, poff, plen;
	u64 id;
	int k, err = 0;

	if (!smp_load_acquire(&s->ring_enabled) || !READ_ONCE(b->activated) ||
	    !ring_eligible(type, nr))
		return 0;

	spin_lock(&s->lock);
	if (s->stopped || READ_ONCE(s->paused) || b->req_state != UKN_REQ_IDLE ||
	    !list_empty(&b->start.link) || s->queued >= s->queue_limit) {
		spin_unlock(&s->lock);
		return 0;
	}
	k = ring_alloc_slot_locked(s, b);
	if (k < 0) {
		spin_unlock(&s->lock);
		return 0;
	}

	id = atomic64_inc_return(&next_id);
	b->call_id = id;
	b->consumed = false;
	req = (struct ukn_request) {
		.id = id, .task = b->task, .call_id = id,
		.slot = b->slot, .generation = b->generation,
		.result = result, .type = type, .arch = APP_ARCH,
		.flags = req_flags, .nr = nr,
		.prepared = prepared, .input_len = input_len,
	};
	b->request.req = req;
	b->req_ordinary = true;
	b->req_state = UKN_REQ_AWAITING;
	atomic_inc(&nr_awaiting_replies);
	b->xfer_phase = (req_flags & UKN_REQ_PULL) ? XFER_PULLED : XFER_NONE;
	b->pull_mask = (req_flags & UKN_REQ_PULL) ? transfer_pull_required(&req) : 0;
	b->push_mask = 0;
	b->pushed_len = 0;
	spin_unlock(&s->lock);

	ctrl = s->ring_ctrl;
	m = &ctrl->slots[k];
	rslot = &s->ring_slots[k];

	if ((req_flags & UKN_REQ_PULL) && b->data) {
		meta = ukn_metadata_size(&req);
		memcpy(rslot, b->data, meta);
		if (input_len) {
			memcpy(rslot->data, b->data->data, input_len);
			pull_len = UKN_PAGE_SIZE + input_len;
		} else {
			pull_len = meta;
		}
		pull_off = 0;
		atomic64_inc(&nr_transfers);
		atomic64_add(meta + input_len, &nr_transfer_bytes);
		if (input_consumed(&req))
			release_private(b);
	}

	/* Publish into shared ring SQ */
	spin_lock(&s->ring_sq_lock);
	m->req = req;
	m->pull_off = pull_off;
	m->pull_len = pull_len;
	m->push_off = 0;
	m->push_len = 0;
	m->req_id = id;
	m->app_sleeping = 0;
	smp_wmb();
	WRITE_ONCE(m->state, UKN_RSLOT_GUEST_READY);
	{
		u32 tail = ctrl->sq_tail;

		ctrl->sq_ring[tail & UKN_RING_SQ_MASK] = (u32)k;
		smp_wmb();
		WRITE_ONCE(ctrl->sq_tail, tail + 1);
	}
	spin_unlock(&s->ring_sq_lock);

	/* Directly raise UKN_IRQ in pinned Guest Arena and wake vCPU0 if sleeping */
	atomic_inc(&s->ring_inflight);
	atomic_or(s->irq_mask, (atomic_t *)s->irq_word);
	smp_mb();
	if (READ_ONCE(ctrl->vcpu_sleeping))
		wake_up(&s->vcpu_wq);

	/* Wait for Guest reply: KVM-style adaptive halt_poll before sleeping. */
	interruptible = (type == UKN_SYSCALL && prepared) || cancellable(type, nr);
	{
		u32 max_poll = READ_ONCE(ukn_poll_ns);
		u32 cur_poll = b->poll_ns;
		bool poll_hit = false;

		if (max_poll > 500000U)
			max_poll = 500000U;
		if (max_poll && cur_poll && atomic_read(&s->ring_inflight) <= 2 &&
		    !ring_reply_ready(s, k) && !need_resched() &&
		    (!interruptible || !signal_pending(current))) {
			u32 limit = min(cur_poll, max_poll);
			u64 deadline = ktime_get_ns() + limit;
			unsigned int iter = 0;

			for (;;) {
				if (ring_reply_ready(s, k)) {
					poll_hit = true;
					break;
				}
				if (need_resched() || atomic_read(&s->ring_inflight) > 2 ||
				    (interruptible && signal_pending(current)))
					break;
				if ((++iter & 15U) == 0 && ktime_get_ns() >= deadline)
					break;
				cpu_relax();
			}
		}

		if (poll_hit) {
			if (cur_poll < max_poll)
				b->poll_ns = min(cur_poll * 2U, max_poll);
		} else if (!ring_reply_ready(s, k)) {
			u64 block_start = max_poll ? ktime_get_ns() : 0;

			WRITE_ONCE(m->app_sleeping, 1);
			smp_mb();
			if (!ring_reply_ready(s, k)) {
				if (interruptible &&
				    wait_event_interruptible(b->replied, ring_reply_ready(s, k))) {
					spin_lock(&s->lock);
					if (!ring_reply_ready(s, k) && !s->stopped &&
					    task_sigpending(current)) {
						publish_locked(b, UKN_CANCEL_SYSCALL, nr, id,
							       0, 0, 0, 0);
						atomic_inc(&nr_cancellations);
						cancelled = true;
					}
					spin_unlock(&s->lock);
					if (cancelled)
						wake_up_all(&s->readable);
				}
				err = wait_event_killable(b->replied, ring_reply_ready(s, k));
			}
			WRITE_ONCE(m->app_sleeping, 0);
			if (max_poll) {
				u64 block_ns = ktime_get_ns() - block_start;

				if (!err && !cancelled && block_ns < max_poll) {
					b->poll_ns = cur_poll ?
						min(cur_poll * 2U, max_poll) :
						min_t(u32, 10000U, max_poll);
				} else {
					b->poll_ns = 0;
				}
			} else if (cur_poll) {
				b->poll_ns = 0;
			}
		}
	}
	atomic_dec(&s->ring_inflight);

	if (READ_ONCE(s->stopped) || err) {
		err = READ_ONCE(s->stopped) ? -ESHUTDOWN : -EINTR;
		spin_lock(&s->lock);
		finish_pending(b);
		b->ring_slot = -1;
		if (smp_load_acquire(&m->state) == UKN_RSLOT_REPLY_READY) {
			WRITE_ONCE(m->state, UKN_RSLOT_FREE);
			s->ring_slot_owner[k] = NULL;
		} else {
			s->ring_slot_owner[k] = UKN_RSLOT_ABANDONED;
		}
		spin_unlock(&s->lock);
		*err_out = err;
		return 1;
	}

	/* Snapshot response and push bounds locally before validating (anti-TOCTOU). */
	smp_rmb();
	r = m->resp;
	poff = READ_ONCE(m->push_off);
	plen = READ_ONCE(m->push_len);

	if (!valid_response_format(s, &r) || r.id != id || r.slot != b->slot) {
		err = -EPROTO;
		goto out_release;
	}
	if (plen) {
		size_t rmeta = ukn_metadata_size(&req);
		u8 part = 0;
		u32 data_len = 0;

		if (!push_allowed(&req) || !b->data ||
		    poff > UKN_SLOT_SIZE || plen > UKN_SLOT_SIZE - poff) {
			err = -EPROTO;
			goto out_release;
		}
		if (poff == 0 && plen == rmeta) {
			part = XFER_PART_META;
		} else if (poff == UKN_PAGE_SIZE) {
			if (prepared && plen > prepared) {
				err = -EPROTO;
				goto out_release;
			}
			part = XFER_PART_DATA;
			data_len = plen;
		} else if (poff == 0 && plen >= UKN_PAGE_SIZE) {
			data_len = plen - UKN_PAGE_SIZE;
			if (prepared && data_len > prepared) {
				err = -EPROTO;
				goto out_release;
			}
			part = XFER_PART_META | XFER_PART_DATA;
		} else {
			err = -EPROTO;
			goto out_release;
		}
		if (part & XFER_PART_META)
			memcpy(b->data, rslot, rmeta);
		if ((part & XFER_PART_DATA) && data_len)
			memcpy(b->data->data, rslot->data, data_len);
		b->push_mask |= part;
		b->xfer_phase = XFER_PUSHED;
		if (part & XFER_PART_DATA)
			b->pushed_len = data_len;
		atomic64_inc(&nr_transfers);
		atomic64_add(((part & XFER_PART_META) ? rmeta : 0) + data_len,
			     &nr_transfer_bytes);
	}
	if (!valid_transition(b, &r)) {
		err = -EPROTO;
		goto out_release;
	}

out_release:
	spin_lock(&s->lock);
	finish_pending(b);
	b->ring_slot = -1;
	WRITE_ONCE(m->state, UKN_RSLOT_FREE);
	s->ring_slot_owner[k] = NULL;
	spin_unlock(&s->lock);

	if (err) {
		*err_out = err;
		return 1;
	}
	*resp = r;
	if (cancelled && !wait_family(nr) &&
	    resp->action == UKN_RETURN && resp->result == -EINTR) {
		*err_out = -ERESTARTSYS;
		return 1;
	}
	if (resp->self_signal)
		send_sig(resp->self_signal, current, 0);
	*err_out = 0;
	return 1;
}

#endif
