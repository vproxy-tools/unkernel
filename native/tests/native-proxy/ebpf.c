/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "kwbpf.h"

int kwring_checks(int jit);
int kwxdp_checks(int net, int jit);
int kwxsk_checks(int jit, int native);

static int fixed_layout(void)
{
	size_t page = getpagesize();
	union bpf_attr attr = { .map_type = BPF_MAP_TYPE_RINGBUF, .max_entries = page };
	int fd = bpf(BPF_MAP_CREATE, &attr);
	CHECK(fd >= 0);
	void *base = mmap(NULL, 4 * page, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	CHECK(base != MAP_FAILED);
	CHECK(mmap(base, page, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_SHARED, fd, 0) == base);
	char *data = (char *)base + page;
	CHECK(mmap(data, 3 * page, PROT_READ, MAP_FIXED | MAP_SHARED, fd, page) == data);
	CHECK(mmap(NULL, page, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == EINVAL);
	CHECK(mprotect(data, page, PROT_READ | PROT_EXEC) == -1 && errno == EACCES);
	CHECK(!close(fd));
	CHECK(!munmap(data, page));
	CHECK(!memcmp(data + page, data + 2 * page, page));
	CHECK(!munmap(base, 4 * page));
	return 0;
}

static int verify_proxy(int jit)
{
	const struct bpf_insn pass[] = {
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 42), EXIT_INSN,
	};
	static char log[1024 * 1024];
	union bpf_attr prog = {
		.prog_type = BPF_PROG_TYPE_SOCKET_FILTER, .insns = (uintptr_t)pass,
		.insn_cnt = COUNT(pass), .license = (uintptr_t)"GPL",
		.log_level = 1, .log_buf = (uintptr_t)log, .log_size = 16,
	};
	union bpf_attr create = {
		.map_type = BPF_MAP_TYPE_ARRAY, .key_size = 4, .value_size = 4, .max_entries = 1,
	};
	int map = bpf(BPF_MAP_CREATE, &create);
	CHECK(map >= 0 && fcntl(map, F_GETFD) == FD_CLOEXEC);
	int copy = dup(map);
	CHECK(copy >= 0 && !close(map));
	struct bpf_map_info info = {};
	union bpf_attr query = { .info = {
		.bpf_fd = copy, .info_len = sizeof(info), .info = (uintptr_t)&info,
	} };
	CHECK(!bpf(BPF_OBJ_GET_INFO_BY_FD, &query) && info.id && info.type == BPF_MAP_TYPE_ARRAY);
	CHECK(info.key_size == 4 && info.value_size == 4 && info.max_entries == 1);
	uint32_t key = 0, value = 123;
	union bpf_attr elem = { .map_fd = map, .key = (uintptr_t)&key, .value = (uintptr_t)&value };
	CHECK(bpf(BPF_MAP_LOOKUP_ELEM, &elem) == -1 && errno == EBADF);
	elem.map_fd = copy;
	CHECK(!bpf(BPF_MAP_LOOKUP_ELEM, &elem) && value == 0);
	union bpf_attr batch = { .batch = { .map_fd = copy, .count = UINT32_MAX,
		.keys = (uintptr_t)&key, .values = (uintptr_t)&value } };
	CHECK(bpf(BPF_MAP_UPDATE_BATCH, &batch) == -1 && errno == E2BIG);
	union bpf_attr btf = { .btf = 1, .btf_size = UINT32_MAX };
	CHECK(bpf(BPF_BTF_LOAD, &btf) == -1 && errno == E2BIG);
	btf.btf_size = 64;
	CHECK(bpf(BPF_BTF_LOAD, &btf) == -1 && errno == EFAULT);
	prog.func_info = 1;
	prog.func_info_cnt = UINT32_MAX;
	prog.func_info_rec_size = sizeof(struct bpf_func_info);
	CHECK(bpf(BPF_PROG_LOAD, &prog) == -1 && errno == E2BIG);
	prog.func_info_cnt = 1;
	CHECK(bpf(BPF_PROG_LOAD, &prog) == -1 && errno == EFAULT);
	prog.func_info = prog.func_info_rec_size = prog.func_info_cnt = 0;
	elem.key = 1;
	CHECK(bpf(BPF_MAP_UPDATE_ELEM, &elem) == -1 && errno == EFAULT);
	elem.key = (uintptr_t)&key;
	elem.value = 1;
	CHECK(bpf(BPF_MAP_LOOKUP_ELEM, &elem) == -1 && errno == EFAULT);
	CHECK(bpf(BPF_MAP_CREATE, (void *)1) == -1 && errno == EFAULT);
	memset(log, 'x', sizeof(log));
	CHECK(bpf(BPF_PROG_LOAD, &prog) == -1 && errno == ENOSPC);
	CHECK(!log[15] && log[16] == 'x');
	CHECK(prog.log_true_size > 16);
	prog.log_size = sizeof(log);
	prog.log_buf = 1;
	CHECK(bpf(BPF_PROG_LOAD, &prog) == -1 && errno == EFAULT);
	prog.log_buf = (uintptr_t)log;
	int fd = bpf(BPF_PROG_LOAD, &prog);
	CHECK(fd == map && fcntl(fd, F_GETFD) == FD_CLOEXEC && strstr(log, "processed"));
	CHECK(log[4095] == 'x');
	CHECK(!execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, jit));
	union bpf_attr run = { .test = { .prog_fd = fd, .data_size_in = 64, .data_in = 1,
		.ctx_size_out = UINT32_MAX, .ctx_out = 1 } };
	CHECK(bpf(BPF_PROG_TEST_RUN, &run) == -1 && errno == E2BIG);
	run.test.ctx_size_out = run.test.ctx_out = 0;
	CHECK(bpf(BPF_PROG_TEST_RUN, &run) == -1 && errno == EFAULT);
	elem.map_fd = fd;
	CHECK(bpf(BPF_MAP_LOOKUP_ELEM, &elem) == -1 && errno == EINVAL);
	int pair[2];
	CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
	CHECK(setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &copy, sizeof(copy)) == -1);
	CHECK(!close(pair[0]) && !close(pair[1]) && !close(copy) && !close(fd));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid)
		_exit(bpf(BPF_MAP_CREATE, &create) == map && bpf(BPF_PROG_LOAD, &prog) >= 0 ? 0 : 1);
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && status == 0);
	CHECK(bpf(BPF_MAP_CREATE, &create) == map);
	/* Leave the final map open for PID 1 teardown. */
	puts("PASS native BPF pointers, verifier logs, FD reuse and exit");
	return 0;
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	if (argc == 3 && !strcmp(argv[1], "direct"))
		return kwdirect_checks(!strcmp(argv[2], "jit"));
	CHECK(argc == 2 || (argc == 3 && (!strcmp(argv[2], "xdp") || !strcmp(argv[2], "xsk"))));
	int jit = !strcmp(argv[1], "jit");
	int ctl = open("/proc/sys/net/core/bpf_jit_enable", O_WRONLY);
	CHECK(ctl >= 0);
	ssize_t n = write(ctl, "1", 1);
	CHECK(jit ? n == 1 : n == -1 && errno == EPERM);
	close(ctl);
	if (argc == 3 && !strcmp(argv[2], "xsk"))
		return kwxsk_checks(jit, 1);
	if (argc == 3)
		return kwxdp_checks(3, jit);
	CHECK(!kwbpf_basic_checks(jit));
	CHECK(!verify_proxy(jit));
	CHECK(!kwring_checks(jit));
	CHECK(!kwmaps_checks(jit));
	CHECK(!fixed_layout());
	puts("RB-05 native libbpf consumer OK");
	CHECK(!kwhooks_checks(jit, 1));
	return 0;
}
