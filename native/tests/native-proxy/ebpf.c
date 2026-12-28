/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "kwbpf.h"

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
	CHECK(argc == 2);
	int jit = !strcmp(argv[1], "jit");
	int ctl = open("/proc/sys/net/core/bpf_jit_enable", O_WRONLY);
	CHECK(ctl >= 0);
	ssize_t n = write(ctl, "1", 1);
	CHECK(jit ? n == 1 : n == -1 && errno == EPERM);
	close(ctl);
	CHECK(!kwbpf_basic_checks(jit));
	CHECK(!verify_proxy(jit));
	return 0;
}
