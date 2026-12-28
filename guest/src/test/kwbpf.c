/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Native kwtest runs as PID 1 in a fresh guest and loads raw instructions. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "kwbpf.h"

static char log_buf[16384];

int bpf(enum bpf_cmd cmd, union bpf_attr *attr)
{
	return syscall(SYS_bpf, cmd, attr, sizeof(*attr));
}

int load(enum bpf_prog_type type, const struct bpf_insn *insns, unsigned count)
{
	return load_hook(type, 0, insns, count);
}

int load_hook(enum bpf_prog_type type, enum bpf_attach_type hook,
	      const struct bpf_insn *insns, unsigned count)
{
	union bpf_attr attr = {
		.prog_type = type, .expected_attach_type = hook, .insns = (uintptr_t)insns, .insn_cnt = count,
		.license = (uintptr_t)"GPL",
	};

	int fd = bpf(BPF_PROG_LOAD, &attr);
	if (fd < 0) {
		int err = errno;
		log_buf[0] = 0;
		attr.log_level = 1;
		attr.log_buf = (uintptr_t)log_buf;
		attr.log_size = sizeof(log_buf);
		int retry = bpf(BPF_PROG_LOAD, &attr);
		if (retry >= 0)
			close(retry);
		printf("ebpf verifier errno=%d %s\n", err, log_buf);
		errno = err;
	}
	return fd;
}

int execution_mode(int fd, enum bpf_prog_type type, int jit)
{
	struct bpf_prog_info info = {};
	union bpf_attr attr = { .info = {
		.bpf_fd = fd, .info_len = sizeof(info), .info = (uintptr_t)&info,
	} };

	CHECK(!bpf(BPF_OBJ_GET_INFO_BY_FD, &attr));
	printf("ebpf type=%u id=%u xlated=%u jited=%u\n", info.type, info.id,
	       info.xlated_prog_len, info.jited_prog_len);
	CHECK(info.id && info.type == type && info.xlated_prog_len && !!info.jited_prog_len == jit);
	return 0;
}

static int map_check(enum bpf_map_type type)
{
	union bpf_attr attr = {
		.map_type = type, .key_size = 4, .value_size = 4, .max_entries = 2,
	};
	int fd = bpf(BPF_MAP_CREATE, &attr);
	uint32_t key = 0, value = 37;

	CHECK(fd >= 0);
	attr = (union bpf_attr){ .map_fd = fd, .key = (uintptr_t)&key, .value = (uintptr_t)&value };
	CHECK(!bpf(BPF_MAP_UPDATE_ELEM, &attr));
	value = 0;
	CHECK(!bpf(BPF_MAP_LOOKUP_ELEM, &attr) && value == 37);
	if (type == BPF_MAP_TYPE_HASH) {
		union bpf_attr del = { .map_fd = fd, .key = (uintptr_t)&key };
		CHECK(!bpf(BPF_MAP_DELETE_ELEM, &del));
		CHECK(bpf(BPF_MAP_LOOKUP_ELEM, &attr) == -1 && errno == ENOENT);
	}
	printf("ebpf map type=%u OK\n", type);
	return fd;
}

static int socket_check(int map, int jit)
{
	/* Return array[0] as the allowed length, or zero on a missing key. */
	const struct bpf_insn filter[] = {
		INSN(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
		INSN(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
		INSN(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
		INSN(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INSN(0, 0, 0, 0, 0),
		INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem),
		INSN(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1, 0),
		INSN(BPF_LDX | BPF_MEM | BPF_W, 0, 0, 0, 0),
		EXIT_INSN,
	};
	int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, filter, COUNT(filter)), pair[2];
	uint32_t key = 0, value = 0;
	union bpf_attr attr = { .map_fd = map, .key = (uintptr_t)&key, .value = (uintptr_t)&value };
	char buf[8];

	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, jit));
	CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
	CHECK(!setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
	close(fd);
	CHECK(send(pair[0], "pass", 4, 0) == 4);
	CHECK(recv(pair[1], buf, sizeof(buf), MSG_DONTWAIT) == 4 && !memcmp(buf, "pass", 4));
	CHECK(!bpf(BPF_MAP_UPDATE_ELEM, &attr));
	CHECK(send(pair[0], "drop", 4, 0) == 4);
	CHECK(recv(pair[1], buf, sizeof(buf), MSG_DONTWAIT) == -1 && errno == EAGAIN);
	CHECK(!setsockopt(pair[1], SOL_SOCKET, SO_DETACH_BPF, &fd, sizeof(fd)));
	CHECK(send(pair[0], "again", 5, 0) == 5);
	CHECK(recv(pair[1], buf, sizeof(buf), MSG_DONTWAIT) == 5 && !memcmp(buf, "again", 5));
	close(pair[0]);
	close(pair[1]);
	puts("ebpf socket pass/drop/detach OK");
	return 0;
}

static int device_check(int jit)
{
	const struct bpf_insn deny[] = {
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
		EXIT_INSN,
	};
	int fd = load(BPF_PROG_TYPE_CGROUP_DEVICE, deny, COUNT(deny));
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_CGROUP_DEVICE, jit));
	CHECK(!mkdir("/tmp/cg", 0700));
	CHECK(!mount("none", "/tmp/cg", "cgroup2", 0, NULL));
	int cg = open("/tmp/cg", O_DIRECTORY | O_RDONLY);
	CHECK(cg >= 0);
	union bpf_attr attr = {
		.target_fd = cg, .attach_bpf_fd = fd, .attach_type = BPF_CGROUP_DEVICE,
	};
	int dev = open("/dev/null", O_WRONLY);
	CHECK(dev >= 0);
	close(dev);
	CHECK(!bpf(BPF_PROG_ATTACH, &attr));
	CHECK(open("/dev/null", O_WRONLY) == -1 && errno == EPERM);
	CHECK(!bpf(BPF_PROG_DETACH, &attr));
	dev = open("/dev/null", O_WRONLY);
	CHECK(dev >= 0);
	close(dev);
	close(cg);
	close(fd);
	CHECK(!umount("/tmp/cg"));
	puts("ebpf device allow/deny/detach OK");
	return 0;
}

int kwbpf_basic_checks(int jit)
{
	const struct bpf_insn invalid[] = { EXIT_INSN };
	CHECK(load(BPF_PROG_TYPE_SOCKET_FILTER, invalid, COUNT(invalid)) == -1 &&
	      errno == EACCES && strstr(log_buf, "R0 !read_ok"));
	int hash = map_check(BPF_MAP_TYPE_HASH);
	CHECK(hash >= 0);
	close(hash);
	int array = map_check(BPF_MAP_TYPE_ARRAY);
	CHECK(array >= 0);
	CHECK(!socket_check(array, jit));
	close(array);
	return 0;
}

int kwbpf_checks(int jit)
{
	CHECK(getpid() == 1);
	CHECK(!kwbpf_basic_checks(jit));
	CHECK(!device_check(jit));
	return 0;
}
