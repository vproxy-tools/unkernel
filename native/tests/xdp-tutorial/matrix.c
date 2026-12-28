// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/filter.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include "kwbpf.h"
#include "matrix.skel.h"

static int run(int fd, uint64_t a, uint64_t b, unsigned expected)
{
	unsigned char input[64] = { [12] = 8 }, output[64] = {};
	memcpy(input+15, &a, sizeof(a));
	memcpy(input+23, &b, sizeof(b));
	LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = input, .data_size_in = sizeof(input),
		    .data_out = output, .data_size_out = sizeof(output));
	CHECK(!bpf_prog_test_run_opts(fd, &t));
	if (t.retval != expected)
		printf("P7e return=%u expected=%u\n", t.retval, expected);
	CHECK(t.retval == expected && t.data_size_out == sizeof(input) && !memcmp(input, output, sizeof(input)));
	return 0;
}

static int arithmetic(struct matrix *m)
{
	static const uint64_t cases[][2] = {
		{ 0, 0 }, { UINT32_MAX, 1 }, { INT64_MAX, 1 }, { 1ULL << 63, 63 },
		{ UINT64_MAX, 0 }, { UINT64_MAX, 1 }, { UINT64_MAX, 0x100000001ULL },
	};
	struct matrix__bss *v = m->bss;
	uint64_t count = UINT64_MAX;
	v->counter = count;
	for (unsigned i = 0; i < COUNT(cases); i++) {
		uint64_t a = cases[i][0], b = cases[i][1];
		CHECK(!run(bpf_program__fd(m->progs.math), a, b, 0));
		CHECK(v->input == a && v->sum == a+b && v->low == (uint32_t)(a+b));
		CHECK(v->quotient == (b ? a/b : 0) && v->shifted == a >> (b&63));
		CHECK(v->old == count);
		count += b;
		CHECK(v->counter == count);
	}
	CHECK(v->branch == 3);
	printf("P7e unaligned arithmetic cases=%u branches=3 atomic=%llu subprogram OK\n",
	       (unsigned)COUNT(cases), (unsigned long long)count);
	return 0;
}

static int classic(void)
{
	struct sock_filter code[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 'x', 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 3),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog prog = { .len = COUNT(code), .filter = code };
	int f[2];
	char buf[8];
	CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, f));
	CHECK(!setsockopt(f[1], SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)));
	CHECK(send(f[0], "drop", 4, 0) == 4 && send(f[0], "xabc", 4, 0) == 4);
	CHECK(recv(f[1], buf, sizeof(buf), MSG_DONTWAIT) == 3 && !memcmp(buf, "xab", 3));
	CHECK(recv(f[1], buf, sizeof(buf), MSG_DONTWAIT) < 0 && errno == EAGAIN);
	close(f[0]);
	close(f[1]);
	puts("P7e classic drop and truncate=3 OK");
	return 0;
}

static int timer_check(struct matrix *m, int fd)
{
	struct matrix__bss *b = m->bss;
	printf("P7e timer step=%d err=%d\n", b->timer_step, b->timer_result);
	CHECK(b->timer_step == 3 && !b->timer_result);
	for (int i = 0; i < 1000 && !b->fired; i++)
		usleep(1000);
	CHECK(b->fired == 1);
	b->timer_op = 1;
	CHECK(!run(fd, 0, 0, 0) && b->timer_result == 1);
	b->timer_op = 2;
	CHECK(!run(fd, 0, 0, 0) && !b->timer_result && b->fired == 1);
	return 0;
}

static int check(const char *name, int jit)
{
	char log[16384] = {};
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_buf = log, .kernel_log_size = sizeof(log));
	struct matrix *m = matrix__open_opts(&opts);
	CHECK(m);
	struct bpf_program *p, *target = bpf_object__find_program_by_name(m->obj, name);
	CHECK(target);
	int mixed = target == m->progs.mixed;
	bpf_object__for_each_program(p, m->obj)
		CHECK(!bpf_program__set_autoload(p, p == target || (mixed && p == m->progs.dest)));
	CHECK(!bpf_program__set_flags(m->progs.math, BPF_F_ANY_ALIGNMENT));
	int err = matrix__load(m);
	if (err) {
		printf("P7e %s err=%d %.120s\n", name, err, strstr(log, "mixing of") ?: log);
		CHECK(!jit && target != m->progs.math && bpf_program__fd(target) < 0);
		CHECK(strstr(log, mixed ? "mixing of tail_calls" : "callbacks are not allowed"));
	} else {
		int fd = bpf_program__fd(target);
		CHECK(!execution_mode(fd, BPF_PROG_TYPE_SCHED_CLS, jit));
		if (target == m->progs.math) {
			CHECK(!arithmetic(m));
		} else if (mixed) {
			int dest = bpf_program__fd(m->progs.dest), key = 0;
			CHECK(jit && !execution_mode(dest, BPF_PROG_TYPE_SCHED_CLS, jit));
			CHECK(!run(fd, 0, 0, 3));
			CHECK(!bpf_map_update_elem(bpf_map__fd(m->maps.targets), &key, &dest, BPF_ANY));
			/* The target replaces dispatch(), then returns to mixed(). */
			CHECK(!run(fd, 0, 0, 1) && m->bss->tail_hits == 1);
		} else {
			CHECK(!run(fd, 0, 0, 0));
			if (target == m->progs.loop_test) {
				CHECK(m->bss->loops == 28);
			} else if (target == m->progs.each) {
				CHECK(jit && m->bss->visits == 10);
			} else {
				CHECK(jit && !timer_check(m, fd));
			}
		}
		printf("P7e %s jit=%d OK\n", name, jit);
	}
	if (jit && target == m->progs.timer_test) {
		struct bpf_prog_info info = {};
		unsigned len = sizeof(info);
		CHECK(!bpf_prog_get_info_by_fd(bpf_program__fd(target), &info, &len));
		matrix__destroy(m);
		for (int i = 0; ; i++) {
			int fd = bpf_prog_get_fd_by_id(info.id);
			if (fd < 0)
				break;
			close(fd);
			CHECK(i < 200);
			usleep(10000);
		}
		CHECK(errno == ENOENT);
		puts("P7e timer fired once, cancel=1, pending teardown OK");
	} else {
		matrix__destroy(m);
	}
	return 0;
}

/* RCU and deferred frees may return pages even after the first fallback.
 * Keep every successful JIT allocation pinned until both probes fail.
 */
static int check_jited(int fd, enum bpf_prog_type type)
{
	struct bpf_prog_info info = {};
	unsigned len = sizeof(info);
	CHECK(fd >= 0 && !bpf_prog_get_info_by_fd(fd, &info, &len));
	printf("P7e reclaimed page type=%u id=%u bytes=%u\n", info.type, info.id, info.jited_prog_len);
	CHECK(info.type == type && info.jited_prog_len);
	return 0;
}

/* Fill the real per-VM pool with socket filters, then use tiny
 * programs for any gaps. A plain filter can fall back to the interpreter.
 * A callback or kfunc must fail at this point. */
static int pressure(void)
{
	static struct bpf_insn code[6000];
	int held[1000], count = 0;
	for (unsigned i = 0; i < COUNT(code)-2; i++)
		code[i] = (struct bpf_insn)INSN(BPF_ST | BPF_MEM | BPF_DW, 10, 0, -8, 0x12340000 + i);
	code[COUNT(code)-2] = (struct bpf_insn)INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 5);
	code[COUNT(code)-1] = (struct bpf_insn)EXIT_INSN;
	for (unsigned n = COUNT(code); ; ) {
		int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, code + COUNT(code)-n, n);
		struct bpf_prog_info info = {};
		unsigned len = sizeof(info);
		CHECK(fd >= 0 && !bpf_prog_get_info_by_fd(fd, &info, &len));
		if (!info.jited_prog_len) {
			close(fd);
			if (n == 2)
				break;
			n = 2;
			continue;
		}
		CHECK(count < (int)COUNT(held));
		held[count++] = fd;
	}
	CHECK(count > 0);
	char log[8192] = {};
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_buf = log, .kernel_log_size = sizeof(log));
	for (;;) {
		log[0] = 0;
		struct matrix *m = matrix__open_opts(&opts);
		CHECK(m);
		struct bpf_program *p;
		bpf_object__for_each_program(p, m->obj)
			CHECK(!bpf_program__set_autoload(p, p == m->progs.each));
		int cb = matrix__load(m);
		int fd = bpf_program__fd(m->progs.each);
		if (cb) {
			printf("P7e pressure callback=%d log=%.160s\n", cb, log);
			CHECK(cb == -EINVAL && strstr(log, "callbacks are not allowed") && fd < 0);
			matrix__destroy(m);
			break;
		}
		CHECK(count < (int)COUNT(held) && !check_jited(fd, BPF_PROG_TYPE_SCHED_CLS));
		held[count] = dup(fd);
		CHECK(held[count] >= 0);
		count++;
		matrix__destroy(m);
	}
	struct btf *btf = btf__parse_raw("/sys/kernel/btf/vmlinux");
	CHECK(btf);
	int id = btf__find_by_name_kind(btf, "bpf_dynptr_from_xdp", BTF_KIND_FUNC);
	CHECK(id > 0);
	btf__free(btf);
	struct bpf_insn kfunc[] = {
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 0),
		INSN(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
		INSN(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16),
		INSN(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_KFUNC_CALL, 0, id),
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_PASS),
		EXIT_INSN,
	};
	int err;
	while ((err = bpf_prog_load(BPF_PROG_TYPE_XDP, NULL, "GPL", kfunc, COUNT(kfunc), NULL)) >= 0) {
		CHECK(count < (int)COUNT(held) && !check_jited(err, BPF_PROG_TYPE_XDP));
		held[count++] = err;
	}
	printf("P7e pressure kfunc=%d held=%d\n", err, count);
	CHECK(err == -524);
	for (int i = 0; i < count; i++)
		close(held[i]);
	for (int i = 0; i < 200; i++) {
		usleep(10000);
		int fd = bpf_prog_load(BPF_PROG_TYPE_XDP, NULL, "GPL", kfunc, COUNT(kfunc), NULL);
		if (fd == -524)
			continue;
		CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_XDP, 1));
		close(fd);
		puts("P7e pressure fallback, required JIT rejection and recovery OK");
		return 0;
	}
	return -1;
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	int jit = argc > 1 && !strcmp(argv[1], "jit");
	CHECK(!classic());
	const char *names[] = { "math", "mixed", "loop_test", "each", "timer_test" };
	for (unsigned i = 0; i < COUNT(names); i++)
		CHECK(!check(names[i], jit));
	if (jit)
		CHECK(!pressure());
	puts("PASS execution matrix");
	return 0;
}
