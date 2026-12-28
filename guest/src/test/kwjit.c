/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "kwbpf.h"

#define ENABLE "/proc/sys/net/core/bpf_jit_enable"
#define MOV(r, v) INSN(BPF_ALU64 | BPF_MOV | BPF_K, r, 0, 0, v)
#define CALL(fn) INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_##fn)

static int set_jit(char value, int denied)
{
	int fd = open(ENABLE, O_WRONLY);
	CHECK(fd >= 0);
	ssize_t n = write(fd, &value, 1);
	CHECK(denied ? n == -1 && errno == EPERM : n == 1);
	close(fd);
	fd = open(ENABLE, O_RDONLY);
	char result;
	CHECK(fd >= 0 && read(fd, &result, 1) == 1 && result == (denied ? '0' : value));
	close(fd);
	return 0;
}

static int target(int len)
{
	/* Keep a callee-saved register live across a real helper call. */
	const struct bpf_insn prog[] = {
		MOV(6, len), CALL(get_smp_processor_id),
		INSN(BPF_ALU64 | BPF_MOV | BPF_X, 0, 6, 0, 0), EXIT_INSN,
	};
	return load(BPF_PROG_TYPE_SOCKET_FILTER, prog, COUNT(prog));
}

static int receive(int pair[2])
{
	char buf[8];

	CHECK(send(pair[0], "abcdefgh", 8, 0) == 8);
	return recv(pair[1], buf, sizeof(buf), MSG_DONTWAIT);
}

static int pin(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

struct shared {
	int started, done, count;
};

static int consume(int pair[2], struct shared *s, int smp)
{
	if (smp && pin(1))
		return 1;
	do {
		int n = receive(pair);
		if (n != 2 && n != 3 && n != 5)
			return 1;
		s->count++;
		__atomic_store_n(&s->started, 1, __ATOMIC_RELEASE);
		if (!smp)
			sched_yield();
	} while (!__atomic_load_n(&s->done, __ATOMIC_ACQUIRE));
	return 0;
}

static int tail_check(void)
{
	union bpf_attr create = {
		.map_type = BPF_MAP_TYPE_PROG_ARRAY, .key_size = 4, .value_size = 4, .max_entries = 1,
	};
	int map = bpf(BPF_MAP_CREATE, &create);
	CHECK(map >= 0);
	const struct bpf_insn caller[] = {
		INSN(BPF_LD | BPF_DW | BPF_IMM, 2, BPF_PSEUDO_MAP_FD, 0, map),
		INSN(0, 0, 0, 0, 0), MOV(3, 0), CALL(tail_call), MOV(0, 5), EXIT_INSN,
	};
	int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, caller, COUNT(caller)), pair[2];
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, 1));
	CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
	CHECK(!setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
	close(fd);
	CHECK(receive(pair) == 5);
	uint32_t key = 0;
	union bpf_attr update = { .map_fd = map, .key = (uintptr_t)&key, .value = (uintptr_t)&fd };
	union bpf_attr del = { .map_fd = map, .key = (uintptr_t)&key };
	fd = target(2);
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, 1));
	CHECK(!bpf(BPF_MAP_UPDATE_ELEM, &update));
	close(fd);
	CHECK(receive(pair) == 2);
	fd = target(3);
	CHECK(fd >= 0 && !bpf(BPF_MAP_UPDATE_ELEM, &update));
	close(fd);
	CHECK(receive(pair) == 3);
	cpu_set_t mask;
	CHECK(!sched_getaffinity(0, sizeof(mask), &mask));
	int smp = !!CPU_ISSET(1, &mask);
	CHECK(CPU_COUNT(&mask) == 1 + smp);
	struct shared *s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
				MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(s != MAP_FAILED);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid)
		_exit(consume(pair, s, smp));
	CHECK(!pin(0));
	int status;
	while (!__atomic_load_n(&s->started, __ATOMIC_ACQUIRE)) {
		CHECK(!waitpid(pid, &status, WNOHANG));
		sched_yield();
	}
	for (int i = 0; i < 128; i++) {
		fd = target(2 + (i & 1));
		CHECK(fd >= 0);
		/* A PROG_ARRAY rejects targets whose JIT mode differs from the caller. */
		CHECK(!bpf(BPF_MAP_UPDATE_ELEM, &update));
		close(fd);
		if (i % 4 == 3)
			CHECK(!bpf(BPF_MAP_DELETE_ELEM, &del));
		if (!smp)
			sched_yield();
	}
	__atomic_store_n(&s->done, 1, __ATOMIC_RELEASE);
	CHECK(waitpid(pid, &status, 0) == pid && status == 0);
	CHECK(s->count > 1 && receive(pair) == 5);
	printf("ebpf indirect tail calls cpus=%d replace=128 delete=32 packets=%d OK\n",
	       smp + 1, s->count);
	CHECK(!sched_setaffinity(0, sizeof(mask), &mask));
	munmap(s, sizeof(*s));
	close(pair[0]);
	close(pair[1]);
	close(map);
	return 0;
}

int kwjit_checks(int denied)
{
	CHECK(!set_jit('1', denied));
	if (denied)
		return 0;

	const struct bpf_insn prog[] = {
		INSN(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, 1), EXIT_INSN,
		CALL(ktime_get_ns), MOV(0, 4), EXIT_INSN,
	};
	int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, prog, COUNT(prog)), pair[2];
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, 1));
	CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
	CHECK(!setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
	CHECK(receive(pair) == 4);
	CHECK(!set_jit('0', 0));
	CHECK(receive(pair) == 4 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, 1));
	int other = target(3);
	CHECK(other >= 0 && !execution_mode(other, BPF_PROG_TYPE_SOCKET_FILTER, 0));
	CHECK(!setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &other, sizeof(other)));
	CHECK(!set_jit('1', 0));
	CHECK(receive(pair) == 3 && !execution_mode(other, BPF_PROG_TYPE_SOCKET_FILTER, 0));
	close(other);
	close(fd);
	close(pair[0]);
	close(pair[1]);
	puts("ebpf subprogram and runtime JIT switch OK");
	return tail_check();
}
