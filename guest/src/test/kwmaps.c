/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/btf.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "kwinsn.h"

static int use_jit;
#define PTR(p) ((uintptr_t)(p))
#define PROGRAM(t, insns) program(t, insns, COUNT(insns))

static int program(int type, const struct bpf_insn *insns, int len)
{
	int fd = load(type, insns, len);
	CHECK(fd >= 0 && !execution_mode(fd, type, use_jit));
	return fd;
}

static int create(int type, int key, int value, int n, int flags)
{
	union bpf_attr a = { .map_type = type, .key_size = key, .value_size = value,
		.max_entries = n, .map_flags = flags };
	return bpf(BPF_MAP_CREATE, &a);
}

static int op(int cmd, int fd, const void *key, void *value, uint64_t flags)
{
	union bpf_attr a = { .map_fd = fd, .key = PTR(key), .value = PTR(value), .flags = flags };
	return bpf(cmd, &a);
}

static int put(int fd, int k, int v)
{
	return op(BPF_MAP_UPDATE_ELEM, fd, &k, &v, BPF_ANY);
}

static int get(int fd, int k, int *v)
{
	return op(BPF_MAP_LOOKUP_ELEM, fd, &k, v, 0);
}

static int run(int fd)
{
	unsigned char pkt[64] = { [12] = 0x88, [13] = 0xb6 };
	union bpf_attr a = { .test = { .prog_fd = fd, .data_in = PTR(pkt), .data_size_in = sizeof(pkt) } };
	CHECK(!bpf(BPF_PROG_TEST_RUN, &a));
	return a.test.retval;
}

static int test_run(void)
{
	int m = create(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0), v;
	CHECK(m >= 0);
	int types[] = { BPF_PROG_TYPE_XDP, BPF_PROG_TYPE_SCHED_CLS, BPF_PROG_TYPE_SOCKET_FILTER };
	for (unsigned i = 0; i < COUNT(types); i++) {
		struct bpf_insn code[] = { HIT(m, 0), MOV(0, 2 + i), EXIT_INSN };
		int fd = PROGRAM(types[i], code);
		unsigned char pkt[64] = { [12] = 0x88, [13] = 0xb6, [50] = 37 }, out[70] = {};
		struct __sk_buff in = {}, result = {};
		struct xdp_md x = { .data_end = sizeof(pkt) };
		union bpf_attr a = { .test = { .prog_fd = fd, .data_in = PTR(pkt), .data_size_in = sizeof(pkt),
			.data_out = PTR(out), .data_size_out = sizeof(out), .ctx_out = PTR(&result),
			.ctx_size_out = i ? sizeof(result) : sizeof(x), .ctx_in = i ? PTR(&in) : PTR(&x),
			.ctx_size_in = i ? sizeof(in) : sizeof(x), .repeat = 3 } };
		CHECK(fd >= 0 && !bpf(BPF_PROG_TEST_RUN, &a));
		CHECK(a.test.retval == 2 + i && a.test.data_size_out == sizeof(pkt));
		CHECK(a.test.ctx_size_out == (i ? sizeof(result) : sizeof(x)));
		if (i == 2)
			memset(pkt, 0, 14);
		CHECK(!memcmp(pkt, out, sizeof(pkt)));
		CHECK(!get(m, 0, &v) && v == (int)(i + 1) * 3);
		x.data_meta = in.data = 1;
		CHECK(bpf(BPF_PROG_TEST_RUN, &a) == -1 && errno == EINVAL);
		if (i == 2) {
			memset(out, 0xa5, sizeof(out));
			a.test.data_size_out = 40;
			a.test.ctx_in = a.test.ctx_out = 0;
			a.test.ctx_size_in = a.test.ctx_size_out = 0;
			CHECK(bpf(BPF_PROG_TEST_RUN, &a) == -1 && errno == ENOSPC);
			CHECK(a.test.data_size_out == 64 && !memcmp(pkt, out, 40) && out[40] == 0xa5);
		}
		close(fd);
	}
	close(m);
	struct bpf_insn code[] = { LD(0,1,0), ST(1,0,99), EXIT_INSN };
	union bpf_attr prog = { .prog_type = BPF_PROG_TYPE_SYSCALL, .insns = PTR(code),
		.insn_cnt = COUNT(code), .license = PTR("GPL") };
	CHECK(bpf(BPF_PROG_LOAD, &prog) == -1 && errno == EINVAL);
	prog.prog_flags = BPF_F_SLEEPABLE;
	int fd = bpf(BPF_PROG_LOAD, &prog);
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SYSCALL, use_jit));
	union bpf_attr a = { .test.prog_fd = fd };
	CHECK(bpf(BPF_PROG_TEST_RUN, &a) == -1 && errno == EINVAL);
	uint32_t context = 71;
	a.test.ctx_size_in = sizeof(context);
	a.test.ctx_in = PTR(&context);
	CHECK(!bpf(BPF_PROG_TEST_RUN, &a) && a.test.retval == 71 && context == 99);
	a.test.repeat = 1;
	CHECK(bpf(BPF_PROG_TEST_RUN, &a) == -1 && errno == EINVAL);
	close(fd);
	puts("M07 XDP/TC/filter packet, context, repeat and sleepable syscall OK");
	return 0;
}

static int hash_maps(void)
{
	int types[] = { BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_LRU_PERCPU_HASH };
	int cpus = sysconf(_SC_NPROCESSORS_CONF);
	CHECK(cpus >= 1 && cpus <= 64);
	for (unsigned i = 0; i < COUNT(types); i++) {
		int fd = create(types[i], 4, 8, 8, 0);
		CHECK(fd >= 0);
		uint64_t values[64];
		for (int k = 0; k < 40; k++) {
			for (int j = 0; j < cpus; j++)
				values[j] = 100 * k + j;
			CHECK(!op(BPF_MAP_UPDATE_ELEM, fd, &k, values, 0));
		}
		int found = 0;
		for (int k = 0; k < 40; k++) {
			memset(values, 0, sizeof(values));
			if (op(BPF_MAP_LOOKUP_ELEM, fd, &k, values, 0)) {
				CHECK(errno == ENOENT && k != 39);
				continue;
			}
			for (int j = 0; j < (i ? cpus : 1); j++)
				CHECK(values[j] == (unsigned)(100 * k + j));
			found++;
		}
		CHECK(found > 0 && found <= 8);
		int last = 39;
		if (i) {
			/* BPF_F_CPU selects the upper 32-bit CPU number. */
			for (int j = 0; j < cpus; j++) {
				uint64_t flags = ((uint64_t)j << 32) | 8;
				uint64_t v = 70 + j;
				CHECK(!op(BPF_MAP_UPDATE_ELEM, fd, &last, &v, flags));
				v = 0;
				CHECK(!op(BPF_MAP_LOOKUP_ELEM, fd, &last, &v, flags) && v == (unsigned)(70 + j));
			}
			CHECK(!op(BPF_MAP_LOOKUP_ELEM, fd, &last, values, 0));
			for (int j = 0; j < cpus; j++)
				CHECK(values[j] == (unsigned)(70 + j));
		}
		CHECK(!op(BPF_MAP_DELETE_ELEM, fd, &last, NULL, 0));
		CHECK(op(BPF_MAP_LOOKUP_ELEM, fd, &last, values, 0) == -1 && errno == ENOENT);
		close(fd);
	}
	/* The guest musl UAPI predates RHASH. */
	union bpf_attr a = { .map_type = BPF_MAP_TYPE_INSN_ARRAY + 1, .key_size = 4,
		.value_size = 4, .max_entries = 256, .map_extra = 2, .map_flags = BPF_F_NO_PREALLOC };
	int fd = bpf(BPF_MAP_CREATE, &a);
	CHECK(fd >= 0);
	int retries = 0;
	for (int k = 0; k < 192; k++) {
		/* The per-CPU BPF allocator refills via irq_work. */
		while (put(fd, k, k * 17)) {
			CHECK((errno == ENOMEM || errno == EBUSY || errno == EAGAIN) && ++retries <= 300);
			usleep(2000);
		}
	}
	for (int k = 1; k < 192; k += 2)
		CHECK(!op(BPF_MAP_DELETE_ELEM, fd, &k, NULL, 0));
	for (int k = 0, v; k < 192; k++) {
		int rc = get(fd, k, &v);
		CHECK(k % 2 ? rc == -1 && errno == ENOENT : !rc && v == k * 17);
	}
	close(fd);
	printf("M01 LRU per-CPU=%d and RHASH 192->96 retries=%d OK\n", cpus, retries);
	return 0;
}

static int trie(int bytes)
{
	struct { uint32_t prefix; unsigned char ip[16]; } key = {0, {0x20, 1, 0xd, 0xb8, 1}};
	int fd = create(BPF_MAP_TYPE_LPM_TRIE, bytes + 4, 4, 8, BPF_F_NO_PREALLOC);
	CHECK(fd >= 0);
	int prefixes[] = {0, bytes * 4, bytes * 8};
	for (int i = 0; i < 3; i++) {
		key.prefix = prefixes[i];
		CHECK(!op(BPF_MAP_UPDATE_ELEM, fd, &key, &i, 0));
	}
	struct bpf_insn ins[] = {
		ST(10,-20,bytes * 8), ST(10,-16,0xb80d0120), ST(10,-12,1), ST(10,-8,0), ST(10,-4,0),
		REG(2,10), ADD(2,-20), MAP(1,fd), CALL(map_lookup_elem), JEQ(0,0,2),
		LD(0,0,0), EXIT_INSN, MOV(0, 3), EXIT_INSN,
	};
	int prog = PROGRAM(BPF_PROG_TYPE_XDP, ins);
	CHECK(prog >= 0);
	for (int i = 2; i >= 0; i--) {
		CHECK(run(prog) == i);
		key.prefix = prefixes[i];
		CHECK(!op(BPF_MAP_DELETE_ELEM, fd, &key, NULL, 0));
	}
	CHECK(run(prog) == 3);
	close(prog);
	close(fd);
	printf("M02 IPv%d LPM exact/parent/default/miss OK\n", bytes == 4 ? 4 : 6);
	return 0;
}

static int nested(int type)
{
	int old = create(BPF_MAP_TYPE_ARRAY, 4, 4, 2, 0);
	union bpf_attr a = { .map_type = type, .key_size = 4, .value_size = 4,
		.max_entries = 1, .inner_map_fd = old };
	int fd = bpf(BPF_MAP_CREATE, &a);
	CHECK(old >= 0 && fd >= 0 && !put(old, 0, 1) && !put(old, 1, 11) && !put(fd, 0, old));
	close(old);
	int bad = create(BPF_MAP_TYPE_ARRAY, 4, 8, 2, 0);
	CHECK(bad >= 0 && put(fd, 0, bad) == -1 && errno == EINVAL);
	close(bad);
	struct bpf_insn ins[] = {
		LOOKUP(fd,0), JEQ(0,0,19), REG(6,0),
		KEY(0), REG(1,6), CALL(map_lookup_elem), JEQ(0,0,12), LD(7,0,0),
		KEY(1), REG(1,6), CALL(map_lookup_elem), JEQ(0,0,5), LD(0,0,0),
		INSN(BPF_ALU64 | BPF_SUB | BPF_X, 0,7,0,0),
		INSN(BPF_JMP | BPF_JNE | BPF_K, 0,0,2,10), REG(0,7), EXIT_INSN,
		MOV(0,0), EXIT_INSN,
	};
	int prog = PROGRAM(BPF_PROG_TYPE_XDP, ins);
	CHECK(prog >= 0 && run(prog) == 1);
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		for (int k = 0; k < 100; k++) {
			int version = run(prog);
			if (version < 1 || version > 33)
				_exit(1);
		}
		_exit(0);
	}
	for (int k = 2; k < 34; k++) {
		int next = create(BPF_MAP_TYPE_ARRAY, 4, 4, 2, 0);
		CHECK(next >= 0 && !put(next, 0, k) && !put(next, 1, k + 10) && !put(fd, 0, next));
		close(next);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && !status && run(prog) == 33);
	close(prog);
	close(fd);
	printf("M03 outer=%d replace/close concurrent reads OK\n", type);
	return 0;
}

static int queue(int type)
{
	int in = create(type, 0, 4, 4, 0), out = create(type, 0, 4, 32, 0), v;
	CHECK(in >= 0 && out >= 0);
	for (v = 1; v <= 4; v++)
		CHECK(!op(BPF_MAP_UPDATE_ELEM, in, NULL, &v, 0));
	CHECK(op(BPF_MAP_UPDATE_ELEM, in, NULL, &v, 0) == -1 && errno == E2BIG);
	CHECK(!op(BPF_MAP_UPDATE_ELEM, in, NULL, &v, BPF_EXIST));
	CHECK(!op(BPF_MAP_LOOKUP_ELEM, in, NULL, &v, 0));
	CHECK(v == (type == BPF_MAP_TYPE_QUEUE ? 2 : 5));
	struct bpf_insn code[] = {
		KEY(0), MAP(1,in), CALL(map_peek_elem), JEQ(0,0,2), MOV(0,0), EXIT_INSN,
		LD(6,10,-4), KEY(0), MAP(1,in), CALL(map_pop_elem), JEQ(0,0,2), MOV(0,0), EXIT_INSN,
		LD(7,10,-4), INSN(BPF_JMP | BPF_JEQ | BPF_X, 6,7,2,0), MOV(0,0), EXIT_INSN,
		ADD(7,100), STX(10,7,-4), REG(2,10), ADD(2,-4), MAP(1,out), MOV(3,0),
		CALL(map_push_elem), ADD(0,1), EXIT_INSN,
	};
	int prog = PROGRAM(BPF_PROG_TYPE_XDP, code);
	CHECK(prog >= 0);
	for (int k = 0; k < 4; k++)
		CHECK(run(prog) == 1);
	CHECK(run(prog) == 0);
	for (int k = 2; k <= 5; k++) {
		CHECK(!op(BPF_MAP_LOOKUP_ELEM, out, NULL, &v, 0) && v == 100 + k);
		CHECK(!op(BPF_MAP_LOOKUP_AND_DELETE_ELEM, out, NULL, &v, 0) && v == 100 + k);
	}
	CHECK(op(BPF_MAP_LOOKUP_AND_DELETE_ELEM, out, NULL, &v, 0) == -1 && errno == ENOENT);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		for (int i = 0; i < 32; i++) {
			if (op(BPF_MAP_UPDATE_ELEM, in, NULL, &i, 0))
				_exit(1);
			if (run(prog) != 1)
				_exit(2);
		}
		_exit(0);
	}
	unsigned seen = 0;
	for (int k = 0; k < 32; k++) {
		for (int j = 0; op(BPF_MAP_LOOKUP_AND_DELETE_ELEM, out, NULL, &v, 0); j++) {
			CHECK(errno == ENOENT && j < 500);
			usleep(1000);
		}
		CHECK(v >= 100 && v < 132);
		unsigned bit = 1u << (v - 100);
		CHECK(!(seen & bit));
		seen |= bit;
	}
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && !status);
	close(in);
	close(out);
	close(prog);
	printf("M04 type=%d order/overwrite/peek concurrent replies=32 OK\n", type);
	return 0;
}

static int bloom(void)
{
	int fd = create(BPF_MAP_TYPE_BLOOM_FILTER, 0, 4, 128, 0);
	CHECK(fd >= 0);
	for (int k = 0; k < 64; k++)
		CHECK(!op(BPF_MAP_UPDATE_ELEM, fd, NULL, &k, 0));
	struct bpf_insn code[] = {
		KEY(51), MAP(1,fd), CALL(map_peek_elem), JEQ(0,0,2), MOV(0,0), EXIT_INSN,
		KEY(64), MAP(1,fd), MOV(3,0), CALL(map_push_elem), ADD(0,1), EXIT_INSN,
	};
	int prog = PROGRAM(BPF_PROG_TYPE_XDP, code);
	CHECK(prog >= 0 && run(prog) == 1);
	int fp = 0;
	for (int k = 0; k < 321; k++) {
		int rc = op(BPF_MAP_LOOKUP_ELEM, fd, NULL, &k, 0);
		if (rc)
			CHECK(k >= 65 && errno == ENOENT);
		else if (k >= 65)
			fp++;
	}
	CHECK(op(BPF_MAP_DELETE_ELEM, fd, NULL, NULL, 0) == -1 && errno == EOPNOTSUPP);
	close(prog);
	close(fd);
	printf("M05 Bloom inserted=65 false positives=%d/256 OK\n", fp);
	return 0;
}

static int batches(int type)
{
	int fd = create(type, 4, 4, 31, 0);
	unsigned keys[31], values[31], cursor;
	CHECK(fd >= 0);
	for (int k = 0; k < 31; k++) {
		keys[k] = k;
		values[k] = 10 + k;
	}
	union bpf_attr a = { .batch = { .map_fd = fd, .keys = PTR(keys), .values = PTR(values),
		.count = COUNT(keys) } };
	CHECK(!bpf(BPF_MAP_UPDATE_BATCH, &a) && a.batch.count == 31);
	if (type == BPF_MAP_TYPE_ARRAY) {
		keys[1] = 31;
		a.batch.count = 2;
		CHECK(bpf(BPF_MAP_UPDATE_BATCH, &a) == -1 && a.batch.count == 1);
		CHECK(bpf(BPF_MAP_DELETE_BATCH, &a) == -1 && errno == 524 /* Linux ENOTSUPP */);
		keys[1] = 1;
	} else {
		a.batch.count = 1;
		CHECK(!bpf(BPF_MAP_DELETE_BATCH, &a) && a.batch.count == 1);
		CHECK(!put(fd, 0, 10));
	}
	for (int pass = 0; pass <= (type == BPF_MAP_TYPE_HASH); pass++) {
		unsigned seen = 0;
		a.batch.in_batch = 0;
		a.batch.out_batch = PTR(&cursor);
		for (int i = 0; ; i++) {
			CHECK(i < 32);
			memset(keys, 0xff, sizeof(keys));
			memset(values, 0xff, sizeof(values));
			a.batch.count = 10;
			int rc = bpf(pass ? BPF_MAP_LOOKUP_AND_DELETE_BATCH : BPF_MAP_LOOKUP_BATCH, &a);
			CHECK((!rc || errno == ENOENT) && a.batch.count <= 10);
			for (unsigned j = 0; j < a.batch.count; j++) {
				CHECK(keys[j] < 31 && values[j] == keys[j] + 10);
				unsigned bit = 1u << keys[j];
				CHECK(!(seen & bit));
				seen |= bit;
			}
			CHECK(keys[a.batch.count] == ~0u && values[a.batch.count] == ~0u);
			if (rc)
				break;
			a.batch.in_batch = PTR(&cursor);
		}
		CHECK(seen == 0x7fffffff);
	}
	int v;
	if (type == BPF_MAP_TYPE_ARRAY) {
		a.batch.in_batch = 0;
		a.batch.count = 1;
		keys[1] = values[1] = ~0u;
		CHECK(!bpf(BPF_MAP_LOOKUP_BATCH, &a) && a.batch.count == 1);
		CHECK(keys[0] == 0 && values[0] == 10 && keys[1] == ~0u && values[1] == ~0u);
	}
	if (type == BPF_MAP_TYPE_HASH)
		CHECK(get(fd, 0, &v) == -1 && errno == ENOENT);
	a.batch.in_batch = 0;
	a.batch.count = 1;
	a.batch.keys = 1;
	CHECK(bpf(BPF_MAP_UPDATE_BATCH, &a) == -1 && errno == EFAULT);
	close(fd);
	printf("M06 type=%d batch cursor and final ENOENT 31/31 OK\n", type);
	return 0;
}

static int stats(int fd, struct bpf_prog_info *info)
{
	memset(info, 0, sizeof(*info));
	union bpf_attr a = { .info = { .bpf_fd = fd, .info_len = sizeof(*info), .info = PTR(info) } };
	return bpf(BPF_OBJ_GET_INFO_BY_FD, &a);
}

static int runtime_stats(void)
{
	int ctl = open("/proc/sys/kernel/bpf_stats_enabled", O_WRONLY);
	CHECK(ctl >= 0 && write(ctl, "0", 1) == 1);
	close(ctl);
	union bpf_attr a = { .enable_stats.type = BPF_STATS_RUN_TIME };
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid)
		_exit(!setuid(65534) && bpf(BPF_ENABLE_STATS, &a) == -1 && errno == EPERM ? 0 : 1);
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && !status);
	struct bpf_insn code[] = { MOV(0, 8), EXIT_INSN };
	int fd = PROGRAM(BPF_PROG_TYPE_SOCKET_FILTER, code);
	int pair[2];
	CHECK(fd >= 0 && !socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
	CHECK(!setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
	int first = bpf(BPF_ENABLE_STATS, &a), second = bpf(BPF_ENABLE_STATS, &a);
	CHECK(first >= 0 && second >= 0 && first != second);
	struct bpf_prog_info info;
	CHECK(!stats(fd, &info) && info.run_cnt == 0);
	for (int j = 0; j < 3; j++) {
		if (j)
			CHECK(!close(j == 1 ? first : second));
		uint64_t start = info.run_time_ns;
		for (int i = 0; i < 64; i++) {
			int v;
			CHECK(write(pair[0], &i, 4) == 4 && read(pair[1], &v, 4) == 4 && i == v);
		}
		CHECK(!stats(fd, &info));
		printf("M08 stage=%d count=%llu time=%llu\n", j, (unsigned long long)info.run_cnt,
		       (unsigned long long)info.run_time_ns);
		CHECK(info.run_cnt == (j ? 128 : 64));
		CHECK(j == 2 ? info.run_time_ns == start : info.run_time_ns > start);
	}
	close(pair[0]);
	close(pair[1]);
	close(fd);
	return 0;
}

static int mapped(void)
{
	int fd = create(BPF_MAP_TYPE_ARRAY, 4, 4, 513, BPF_F_MMAPABLE);
	CHECK(fd >= 0);
	int rw = PROT_READ | PROT_WRITE;
	CHECK(mmap(NULL, 12288, PROT_READ, MAP_SHARED, fd, 0) == MAP_FAILED);
	CHECK(mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 8192) == MAP_FAILED);
	uint64_t *p = mmap(NULL, 8192, rw, MAP_SHARED, fd, 0);
	uint64_t *q = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 4096);
	CHECK(p != MAP_FAILED && q != MAP_FAILED);
	for (int i = 0; i < 1024; i++)
		CHECK(p[i] == 0);
	CHECK(mprotect(q, 4096, rw) == -1 && errno == EACCES);
	CHECK(mprotect(p, 4096, PROT_READ | PROT_EXEC) == -1 && errno == EACCES);
	union bpf_attr freeze = { .map_fd = fd };
	CHECK(bpf(BPF_MAP_FREEZE, &freeze) == -1 && errno == EBUSY);
	p[512] = 17;
	struct bpf_insn ins[] = {
		LOOKUP(fd,512), JEQ(0,0,3), LD(1,0,0), ST(0,0,23), REG(0,1), EXIT_INSN,
	};
	int prog = PROGRAM(BPF_PROG_TYPE_XDP, ins);
	CHECK(prog >= 0 && run(prog) == 17 && p[512] == 23 && q[0] == 23);
	close(prog);
	CHECK(!munmap(p, 8192));
	for (int i = 0; bpf(BPF_MAP_FREEZE, &freeze); i++) {
		CHECK(errno == EBUSY && i < 100);
		usleep(10000);
	}
	CHECK(put(fd, 0, 1) == -1 && errno == EPERM);
	CHECK(mmap(NULL, 4096, rw, MAP_SHARED, fd, 0) == MAP_FAILED);
	close(fd);
	CHECK(q[0] == 23 && !munmap(q, 4096));
	puts("D01 Array shared second page, bounds, freeze and fd lifetime OK");
	return 0;
}

static int int_btf(void)
{
	const struct {
		struct btf_header hdr;
		struct btf_type type;
		uint32_t bits;
		char names[5];
	} data = {
		.hdr = { .magic = BTF_MAGIC, .version = BTF_VERSION, .hdr_len = sizeof(struct btf_header),
			 .type_len = 16, .str_off = 16, .str_len = 5 },
		.type = { .name_off = 1, .info = BTF_KIND_INT << 24, .size = 4 },
		.bits = (BTF_INT_SIGNED << 24) | 32, .names = "\0int",
	};
	union bpf_attr a = { .btf = PTR(&data), .btf_size = sizeof(data.hdr) + 21 };
	int fd = bpf(BPF_BTF_LOAD, &a);
	CHECK(fd >= 0);
	unsigned char bytes[128] = {};
	struct bpf_btf_info info = { .btf = PTR(bytes), .btf_size = sizeof(bytes) };
	union bpf_attr q = { .info = { .bpf_fd = fd, .info_len = sizeof(info), .info = PTR(&info) } };
	CHECK(!bpf(BPF_OBJ_GET_INFO_BY_FD, &q));
	CHECK(info.id && info.btf == PTR(bytes) && info.btf_size == a.btf_size);
	CHECK(!memcmp(bytes, &data, a.btf_size));
	union bpf_attr id = { .btf_id = info.id };
	int copy = bpf(BPF_BTF_GET_FD_BY_ID, &id);
	close(fd);
	return copy;
}

static int storage(void)
{
	int types[] = { BPF_MAP_TYPE_SK_STORAGE, BPF_MAP_TYPE_TASK_STORAGE, BPF_MAP_TYPE_CGRP_STORAGE };
	int btf = int_btf();
	CHECK(btf >= 0);
	CHECK(!mkdir("/tmp/storage", 0700) && !mount("none", "/tmp/storage", "cgroup2", 0, NULL));
	CHECK(!mkdir("/tmp/storage/a", 0700) && !mkdir("/tmp/storage/b", 0700));
	int a[3], b[3];
	int pair[2];
	CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	a[0] = pair[0];
	b[0] = pair[1];
	a[1] = syscall(SYS_pidfd_open, getpid(), 0);
	a[2] = open("/tmp/storage/a", O_RDONLY | O_DIRECTORY);
	b[2] = open("/tmp/storage/b", O_RDONLY | O_DIRECTORY);
	int barrier[2];
	CHECK(!pipe(barrier));
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		close(barrier[1]);
		char c;
		_exit(read(barrier[0], &c, 1) == 0 ? 0 : 1);
	}
	close(barrier[0]);
	b[1] = syscall(SYS_pidfd_open, child, 0);
	for (unsigned i = 0; i < COUNT(types); i++) {
		CHECK(a[i] >= 0 && b[i] >= 0);
		union bpf_attr attr = { .map_type = types[i], .key_size = 4, .value_size = 4,
			.map_flags = BPF_F_NO_PREALLOC };
		CHECK(bpf(BPF_MAP_CREATE, &attr) == -1 && errno == EINVAL);
		attr.btf_fd = btf;
		attr.btf_key_type_id = attr.btf_value_type_id = 1;
		int fd = bpf(BPF_MAP_CREATE, &attr), v;
		CHECK(fd >= 0 && put(fd, btf, 0) == -1);
		CHECK(!put(fd, a[i], 37) && !put(fd, b[i], 41));
		CHECK(!get(fd, a[i], &v) && v == 37);
		CHECK(!op(BPF_MAP_DELETE_ELEM, fd, &a[i], NULL, 0));
		CHECK(get(fd, a[i], &v) == -1 && errno == ENOENT);
		CHECK(!get(fd, b[i], &v) && v == 41);
		CHECK(!put(fd, a[i], 39));
		close(a[i]);
		CHECK(dup2(b[i], a[i]) == a[i] && !get(fd, a[i], &v) && v == 41);
		close(a[i]);
		close(b[i]);
		close(fd);
		printf("D06 storage type=%d BTF/owner/FD reuse OK\n", types[i]);
	}
	close(barrier[1]);
	int status;
	CHECK(waitpid(child, &status, 0) == child && !status);
	close(btf);
	CHECK(!rmdir("/tmp/storage/a") && !rmdir("/tmp/storage/b"));
	CHECK(!umount("/tmp/storage") && !rmdir("/tmp/storage"));
	return 0;
}

int kwmaps_checks(int jit)
{
	use_jit = jit;
	CHECK(!test_run());
	CHECK(!runtime_stats() && !mapped() && !storage());
	CHECK(!hash_maps() && !trie(4) && !trie(16));
	CHECK(!queue(BPF_MAP_TYPE_QUEUE) && !queue(BPF_MAP_TYPE_STACK));
	CHECK(!bloom() && !batches(BPF_MAP_TYPE_ARRAY) && !batches(BPF_MAP_TYPE_HASH));
	CHECK(!nested(BPF_MAP_TYPE_ARRAY_OF_MAPS) && !nested(BPF_MAP_TYPE_HASH_OF_MAPS));
	return 0;
}
