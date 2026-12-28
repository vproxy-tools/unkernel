/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef UK_GUEST_BPF_H
#define UK_GUEST_BPF_H

#include <uapi/linux/bpf.h>
#include "uk_native_bpf.h"

static int bpf_map_layout(struct binding *b, struct ukn_bpf *w)
{
	struct ukn_response reply;
	int err;

	w->layout = 1;
	err = exchange_pull(b, UKN_SYSCALL, __NR_bpf, 0, sizeof(*w), &reply);
	if (err)
		return err;
	if (reply.action != UKN_RETURN || reply.result > 0)
		return -EPROTO;
	if (reply.result)
		return reply.result;
	if (reply.len != sizeof(*w))
		return -EPROTO;
	w->layout = 0;
	if (w->first > UKN_BPF_BYTES || w->second > UKN_BPF_BYTES - w->first ||
	    w->output > UKN_BPF_BYTES)
		return -E2BIG;
	return 0;
}

static long guest_bpf(struct binding *b, struct ukn_slot *slot, const unsigned long *args)
{
	struct ukn_bpf *w = (void *)slot->data;
	union bpf_attr __user *user = (void __user *)args[1];
	union bpf_attr *attr = (void *)w->attr;
	struct ukn_response resp;
	u32 cmd = args[0], size = args[2], capacity, input;
	void __user *dest = NULL;
	int err;

	BUILD_BUG_ON(sizeof(*attr) > sizeof(w->attr));
	if (size > sizeof(w->attr))
		return -E2BIG;
	memset(w, 0, sizeof(*w));
	if (copy_from_user(w->attr, user, size))
		return -EFAULT;
	w->size = size;
	switch (cmd) {
	case BPF_MAP_CREATE:
	case BPF_MAP_GET_FD_BY_ID:
	case BPF_MAP_FREEZE:
	case BPF_PROG_ATTACH:
	case BPF_PROG_DETACH:
		break;
	case BPF_PROG_LOAD:
		if (attr->insn_cnt > UKN_BPF_BYTES / sizeof(struct bpf_insn))
			return -E2BIG;
		w->first = attr->insn_cnt * sizeof(struct bpf_insn);
		if (copy_from_user(w->bytes, u64_to_user_ptr(attr->insns), w->first))
			return -EFAULT;
		err = copy_bounded_path((char *)w->bytes + w->first,
					min_t(size_t, UKN_BPF_BYTES - w->first, 128),
					attr->license);
		if (err < 0)
			return err;
		w->second = err;
		/* Large libbpf buffers are fine. The guest reports ENOSPC and
		 * log_true_size if the actual log cannot fit in a reply.
		 */
		attr->log_size = min_t(u32, attr->log_size, UKN_BPF_BYTES);
		w->output = attr->log_size;
		dest = u64_to_user_ptr(attr->log_buf);
		if (w->output && !dest)
			return -EFAULT;
		attr->insns = attr->license = attr->log_buf = 0;
		if (attr->func_info || attr->line_info || attr->fd_array || attr->core_relos)
			return -EOPNOTSUPP;
		break;
	case BPF_MAP_LOOKUP_ELEM:
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_GET_NEXT_KEY: {
		void __user *key = u64_to_user_ptr(attr->key);
		void __user *value = u64_to_user_ptr(attr->value);

		attr->key = attr->value = 0;
		err = bpf_map_layout(b, w);
		if (err)
			return err;
		if (!key && cmd == BPF_MAP_GET_NEXT_KEY)
			w->first = 0;
		if (w->first && copy_from_user(w->bytes, key, w->first))
			return -EFAULT;
		if (w->second && copy_from_user(w->bytes + w->first, value, w->second))
			return -EFAULT;
		dest = value;
		break;
	}
	case BPF_OBJ_GET_INFO_BY_FD:
		if (attr->info.info_len > UKN_BPF_BYTES)
			return -E2BIG;
		dest = u64_to_user_ptr(attr->info.info);
		w->output = attr->info.info_len;
		/* Only the initial, zero-initialized metadata query is supported.
		 * Never forward embedded pointers for second-pass arrays.
		 */
		if (copy_from_user(w->bytes, dest, w->output))
			return -EFAULT;
		if (memchr_inv(w->bytes, 0, w->output))
			return -EOPNOTSUPP;
		attr->info.info = 0;
		break;
	default:
		return -EOPNOTSUPP;
	}
	input = sizeof(*w) + w->first + w->second;
	capacity = w->output;
	err = exchange_pull(b, UKN_SYSCALL, __NR_bpf, 0, input, &resp);
	if (err)
		return err;
	if (resp.action != UKN_RETURN && resp.action != UKN_INSTALL_FD)
		return -EPROTO;
	if (resp.len) {
		if (resp.len < sizeof(*w) || resp.len - sizeof(*w) > capacity ||
		    resp.len != sizeof(*w) + w->output)
			err = -EPROTO;
		else if (w->output && copy_to_user(dest, w->bytes, w->output))
			err = -EFAULT;
		else if (cmd == BPF_OBJ_GET_INFO_BY_FD &&
			 put_user(w->output, &user->info.info_len))
			err = -EFAULT;
		else if (cmd == BPF_PROG_LOAD && size >= offsetofend(union bpf_attr, log_true_size) &&
			 put_user(w->log_true_size, &user->log_true_size))
			err = -EFAULT;
	}
	if (resp.action == UKN_INSTALL_FD) {
		if (cmd != BPF_MAP_CREATE && cmd != BPF_MAP_GET_FD_BY_ID && cmd != BPF_PROG_LOAD)
			err = -EPROTO;
		if (err) {
			/* Release the guest file without publishing a placeholder. */
			exchange_scalar(b, UKN_HOST_RESULT, __NR_bpf, err, &resp);
			return err;
		}
		return install_descriptor(b, __NR_bpf, args, NULL, NULL, true, NULL);
	}
	return err ?: resp.result;
}
#endif
