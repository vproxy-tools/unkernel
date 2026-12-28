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
	void __user *arrays[4] = {};
	u32 batch_count = 0, batch_keys = 0;
	u32 data_len = 0, ctx_len = 0, ctx_in = 0;
	bool batch = false;
	void __user *dest = NULL;
	u64 map_ids = 0, btf_ptr = 0;
	u32 map_count = 0;
	int err;

	BUILD_BUG_ON(sizeof(*attr) > sizeof(w->attr));
	if (size > sizeof(w->attr))
		return -E2BIG;
	memset(w, 0, sizeof(*w));
	if (copy_from_user(w->attr, user, size))
		return -EFAULT;
	w->size = size;
	switch (cmd) {
	case BPF_OBJ_PIN:
	case BPF_OBJ_GET:
		err = copy_bounded_path((char *)w->bytes, PATH_MAX, attr->pathname);
		if (err < 0)
			return err;
		w->first = err;
		attr->pathname = 0;
		break;
	case BPF_PROG_QUERY:
		if (size < offsetofend(union bpf_attr, query.count))
			return -EINVAL;
		if (attr->query.count > UKN_BPF_BYTES / (4 * sizeof(u32)))
			return -E2BIG;
		w->output = attr->query.count * 4 * sizeof(u32);
		arrays[0] = u64_to_user_ptr(attr->query.prog_ids);
		arrays[1] = u64_to_user_ptr(attr->query.prog_attach_flags);
		arrays[2] = u64_to_user_ptr(attr->query.link_ids);
		arrays[3] = u64_to_user_ptr(attr->query.link_attach_flags);
		attr->query.prog_ids = !!arrays[0];
		attr->query.prog_attach_flags = !!arrays[1];
		attr->query.link_ids = !!arrays[2];
		attr->query.link_attach_flags = !!arrays[3];
		break;
	case BPF_BTF_GET_FD_BY_ID:
	case BPF_ENABLE_STATS:
	case BPF_LINK_CREATE:
	case BPF_LINK_UPDATE:
	case BPF_LINK_DETACH:
	case BPF_PROG_GET_FD_BY_ID:
	case BPF_LINK_GET_FD_BY_ID:
	case BPF_MAP_CREATE:
	case BPF_MAP_GET_FD_BY_ID:
	case BPF_MAP_FREEZE:
	case BPF_PROG_ATTACH:
	case BPF_PROG_DETACH:
		break;
	case BPF_PROG_LOAD: {
		u64 funcs = (u64)attr->func_info_cnt * attr->func_info_rec_size;
		u64 lines = (u64)attr->line_info_cnt * attr->line_info_rec_size;
		u32 off;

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
		off = w->first + w->second;
		if (funcs > UKN_BPF_BYTES - off || lines > UKN_BPF_BYTES - off - funcs)
			return -E2BIG;
		if ((funcs && copy_from_user(w->bytes + off, u64_to_user_ptr(attr->func_info), funcs)) ||
		    (lines && copy_from_user(w->bytes + off + funcs, u64_to_user_ptr(attr->line_info), lines)))
			return -EFAULT;
		w->second += funcs + lines;
		attr->func_info = attr->line_info = 0;
		/* Large libbpf buffers are fine. The guest reports ENOSPC and
		 * log_true_size if the actual log cannot fit in a reply.
		 */
		attr->log_size = min_t(u32, attr->log_size, UKN_BPF_BYTES);
		w->output = attr->log_size;
		dest = u64_to_user_ptr(attr->log_buf);
		if (w->output && !dest)
			return -EFAULT;
		attr->insns = attr->license = attr->log_buf = 0;
		if (attr->fd_array || attr->core_relos)
			return -EOPNOTSUPP;
		break;
	}
	case BPF_BTF_LOAD:
		if (attr->btf_size > UKN_BPF_BYTES)
			return -E2BIG;
		w->first = attr->btf_size;
		if (copy_from_user(w->bytes, u64_to_user_ptr(attr->btf), w->first))
			return -EFAULT;
		dest = u64_to_user_ptr(attr->btf_log_buf);
		attr->btf_log_size = min_t(u32, attr->btf_log_size, UKN_BPF_BYTES);
		w->output = attr->btf_log_size;
		if (w->output && !dest)
			return -EFAULT;
		attr->btf = attr->btf_log_buf = 0;
		break;
	case BPF_PROG_TEST_RUN:
		if (size < offsetofend(union bpf_attr, test.duration))
			return -EINVAL;
		data_len = attr->test.data_size_out;
		ctx_len = attr->test.ctx_size_out;
		ctx_in = attr->test.ctx_size_in;
		if ((u64)attr->test.data_size_in + ctx_in > UKN_BPF_BYTES ||
		    (u64)data_len + ctx_len + ctx_in > UKN_BPF_BYTES)
			return -E2BIG;
		if (!!attr->test.ctx_in != !!ctx_in || !!attr->test.ctx_out != !!ctx_len ||
		    !!attr->test.data_out != !!data_len)
			return -EINVAL;
		w->first = attr->test.data_size_in;
		w->second = ctx_in;
		w->output = data_len + ctx_len + ctx_in;
		arrays[0] = u64_to_user_ptr(attr->test.data_out);
		arrays[1] = u64_to_user_ptr(attr->test.ctx_out);
		arrays[2] = u64_to_user_ptr(attr->test.ctx_in);
		if (copy_from_user(w->bytes, u64_to_user_ptr(attr->test.data_in), w->first) ||
		    (ctx_in && copy_from_user(w->bytes + w->first, arrays[2], ctx_in)))
			return -EFAULT;
		attr->test.data_in = attr->test.data_out = 0;
		attr->test.ctx_in = attr->test.ctx_out = 0;
		break;
	case BPF_MAP_LOOKUP_BATCH:
	case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
	case BPF_MAP_UPDATE_BATCH:
	case BPF_MAP_DELETE_BATCH:
		if (size < offsetofend(union bpf_attr, batch.map_fd))
			return -EINVAL;
		batch = true;
		batch_count = attr->batch.count;
		arrays[0] = u64_to_user_ptr(attr->batch.in_batch);
		arrays[1] = u64_to_user_ptr(attr->batch.out_batch);
		arrays[2] = u64_to_user_ptr(attr->batch.keys);
		arrays[3] = u64_to_user_ptr(attr->batch.values);
		attr->batch.in_batch = !!arrays[0];
		attr->batch.out_batch = attr->batch.keys = attr->batch.values = 0;
		err = bpf_map_layout(b, w);
		if (err)
			return err;
		batch_keys = w->batch_keys;
		if (w->output) {
			if (w->output < sizeof(u32) || batch_keys > w->output - sizeof(u32) ||
			    (w->first && w->first != sizeof(u32)) || w->second)
				return -EPROTO;
			if (batch_count && (!arrays[1] || !arrays[2] || !arrays[3]))
				return -EFAULT;
			if (w->first && copy_from_user(w->bytes, arrays[0], w->first))
				return -EFAULT;
		} else if ((w->first && copy_from_user(w->bytes, arrays[2], w->first)) ||
			   (w->second && copy_from_user(w->bytes + w->first, arrays[3], w->second))) {
			return -EFAULT;
		}
		break;
	case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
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
		/* libxdp enumerates a program's maps with a second query.
		 * Only send the count. The caller's pointer stays here.
		 */
		if (copy_from_user(w->bytes, dest, w->output))
			return -EFAULT;
		if (w->output == sizeof(struct bpf_btf_info)) {
			struct bpf_btf_info *info = (void *)w->bytes;

			if (info->btf_size) {
				if (!info->btf)
					return -EFAULT;
				if (info->btf_size > UKN_BPF_BYTES - sizeof(*info))
					return -E2BIG;
				btf_ptr = info->btf;
				info->btf = 0;
				w->output += info->btf_size;
				info->btf_size = 0;
				w->layout = UKN_BPF_BTF_INFO;
			}
		}
		if (btf_ptr) {
			if (memchr_inv(w->bytes, 0, sizeof(struct bpf_btf_info)))
				return -EOPNOTSUPP;
			attr->info.info = 0;
			break;
		}
		if (w->output >= offsetofend(struct bpf_prog_info, map_ids)) {
			struct bpf_prog_info *info = (void *)w->bytes;

			map_count = info->nr_map_ids;
			map_ids = info->map_ids;
			if (map_count > (UKN_BPF_BYTES - w->output) / sizeof(u32))
				return -E2BIG;
			if (map_count && !map_ids)
				return -EFAULT;
			if (!map_count && map_ids)
				return -EOPNOTSUPP;
			info->nr_map_ids = 0;
			info->map_ids = 0;
		}
		if (memchr_inv(w->bytes, 0, w->output))
			return -EOPNOTSUPP;
		w->layout = map_count;
		w->output += map_count * sizeof(u32);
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
		else if (batch) {
			u32 count = attr->batch.count;

			if (count > batch_count || w->output != capacity)
				return -EPROTO;
			if (capacity && count && (!resp.result || resp.result == -ENOENT ||
						  resp.result == -ENOSPC)) {
				u32 values = capacity - sizeof(u32) - batch_keys;

				if (copy_to_user(arrays[1], w->bytes, sizeof(u32)) ||
				    copy_to_user(arrays[2], w->bytes + 4, batch_keys / batch_count * count) ||
				    copy_to_user(arrays[3], w->bytes + 4 + batch_keys, values / batch_count * count))
					return -EFAULT;
			}
			if (put_user(count, &user->batch.count))
				return -EFAULT;
		} else if (cmd == BPF_PROG_TEST_RUN) {
			u32 data = attr->test.data_size_out;
			u32 ctx = attr->test.ctx_size_out;

			if (w->output != capacity)
				return -EPROTO;
			if ((data_len && copy_to_user(arrays[0], w->bytes, min(data, data_len))) ||
			    (ctx_len && copy_to_user(arrays[1], w->bytes + data_len, min(ctx, ctx_len))) ||
			    (ctx_in && !w->first &&
			     copy_to_user(arrays[2], w->bytes + data_len + ctx_len, ctx_in)) ||
			    put_user(data, &user->test.data_size_out) ||
			    put_user(attr->test.retval, &user->test.retval) ||
			    put_user(attr->test.duration, &user->test.duration) ||
			    (size >= offsetofend(union bpf_attr, test.ctx_size_out) &&
			     put_user(ctx, &user->test.ctx_size_out)))
				return -EFAULT;
		} else if (cmd == BPF_PROG_QUERY) {
			u32 stride = capacity / 4;
			u32 bytes = min_t(u32, stride / sizeof(u32), attr->query.count) * sizeof(u32);
			int i;

			if (w->output != capacity)
				return -EPROTO;
			for (i = 0; i < ARRAY_SIZE(arrays); i++)
				if (arrays[i] && copy_to_user(arrays[i], w->bytes + stride * i, bytes))
					return -EFAULT;
			if (put_user(attr->query.count, &user->query.count) ||
			    put_user(attr->query.attach_flags, &user->query.attach_flags) ||
			    (size >= offsetofend(union bpf_attr, query.revision) &&
			     put_user(attr->query.revision, &user->query.revision)))
				return -EFAULT;
		} else if (cmd == BPF_OBJ_GET_INFO_BY_FD && btf_ptr) {
			struct bpf_btf_info *info = (void *)w->bytes;
			u32 bytes;

			if (w->output != capacity)
				return -EPROTO;
			bytes = min_t(u32, info->btf_size, capacity - sizeof(*info));
			info->btf = btf_ptr;
			if (copy_to_user(u64_to_user_ptr(btf_ptr), info + 1, bytes) ||
			    copy_to_user(dest, info, sizeof(*info)) ||
			    put_user(sizeof(*info), &user->info.info_len))
				return -EFAULT;
		} else if (cmd == BPF_OBJ_GET_INFO_BY_FD && map_count) {
			struct bpf_prog_info *info = (void *)w->bytes;
			u32 bytes = map_count * sizeof(u32);
			u32 actual;

			if (w->output < bytes + offsetofend(struct bpf_prog_info, map_ids))
				return -EPROTO;
			actual = w->output - bytes;
			info->map_ids = map_ids;
			bytes = min(map_count, info->nr_map_ids) * sizeof(u32);
			if (copy_to_user(u64_to_user_ptr(map_ids), w->bytes + actual, bytes) ||
			    copy_to_user(dest, info, actual) || put_user(actual, &user->info.info_len))
				return -EFAULT;
		} else if (w->output && copy_to_user(dest, w->bytes, w->output))
			err = -EFAULT;
		else if (cmd == BPF_OBJ_GET_INFO_BY_FD &&
			 put_user(w->output, &user->info.info_len))
			err = -EFAULT;
		else if (cmd == BPF_BTF_LOAD && size >= offsetofend(union bpf_attr, btf_log_true_size) &&
			 put_user(w->log_true_size, &user->btf_log_true_size))
			err = -EFAULT;
		else if (cmd == BPF_PROG_LOAD && size >= offsetofend(union bpf_attr, log_true_size) &&
			 put_user(w->log_true_size, &user->log_true_size))
			err = -EFAULT;
	}
	if (resp.action == UKN_INSTALL_FD) {
		if (cmd != BPF_ENABLE_STATS && cmd != BPF_BTF_LOAD && cmd != BPF_BTF_GET_FD_BY_ID &&
		    cmd != BPF_MAP_CREATE && cmd != BPF_MAP_GET_FD_BY_ID &&
		    cmd != BPF_PROG_LOAD && cmd != BPF_PROG_GET_FD_BY_ID &&
		    cmd != BPF_LINK_CREATE && cmd != BPF_LINK_GET_FD_BY_ID && cmd != BPF_OBJ_GET)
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
