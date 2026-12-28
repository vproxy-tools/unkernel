/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Exercise the guest mmap ABI with the kernel tree's libbpf consumer. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "kwbpf.h"
#include "libbpf.h"

enum action { OUTPUT, RESERVE, DISCARD, PAIR, DYNPTR };
static int expect_jit;

struct fixture {
	int map, errors, sock[2];
	size_t size, len;
	uint64_t pos;
	struct ring_buffer *manager;
	struct ring *ring;
	unsigned char *alias;
};

static int sample(void *ctx, void *data, size_t len)
{
	struct fixture *f = ctx;
	uint64_t pos;

	CHECK(len == f->len);
	memcpy(&pos, data, sizeof(pos));
	CHECK(pos == f->pos);
	for (size_t i = sizeof(pos); i < len; i++)
		CHECK(((unsigned char *)data)[i] == 0x5a);
	f->pos += (len + BPF_RINGBUF_HDR_SZ + 7) & ~7UL;
	return 0;
}

static int create_ring(unsigned size, unsigned flags)
{
	union bpf_attr attr = {
		.map_type = BPF_MAP_TYPE_RINGBUF, .max_entries = size, .map_flags = flags,
	};
	return bpf(BPF_MAP_CREATE, &attr);
}

static int setup(struct fixture *f, unsigned size)
{
	union bpf_attr attr = {
		.map_type = BPF_MAP_TYPE_ARRAY, .key_size = 4, .value_size = 4, .max_entries = 1,
	};
	*f = (struct fixture){ .size = size, .len = 8 };
	f->map = create_ring(size, 0);
	CHECK(f->map >= 0);
	f->errors = bpf(BPF_MAP_CREATE, &attr);
	CHECK(f->errors >= 0);
	f->manager = ring_buffer__new(f->map, sample, f, NULL);
	CHECK(f->manager);
	f->ring = ring_buffer__ring(f->manager, 0);
	CHECK(f->ring && ring__size(f->ring) == size);
	f->alias = mmap(NULL, 2 * size, PROT_READ, MAP_SHARED, f->map, 2 * getpagesize());
	CHECK(f->alias != MAP_FAILED);
	CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, f->sock));
	return 0;
}

static void teardown(struct fixture *f)
{
	close(f->sock[0]);
	close(f->sock[1]);
	ring_buffer__free(f->manager);
	munmap(f->alias, 2 * f->size);
	close(f->errors);
	if (f->map >= 0)
		close(f->map);
}

/* Each event starts with the absolute position returned by ringbuf_query.
 * Use immediate sizes so the verifier knows the exact reservation bounds.
 * R6 holds the ring, R7 the position and R8 the first pending reservation.
 */
static int attach(struct fixture *f, enum action action, unsigned len, unsigned flags)
{
	struct bpf_insn prog[1200];
	unsigned n = 0, fail, done;

#define EMIT(...) prog[n++] = (struct bpf_insn)INSN(__VA_ARGS__)
#define MOV(r, v) EMIT(BPF_ALU64 | BPF_MOV | BPF_K, r, 0, 0, v)
#define COPY(r, s) EMIT(BPF_ALU64 | BPF_MOV | BPF_X, r, s, 0, 0)
#define ADD(r, v) EMIT(BPF_ALU64 | BPF_ADD | BPF_K, r, 0, 0, v)
#define CALL(fn) EMIT(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_##fn)
#define MAP(r, fd) do { \
	EMIT(BPF_LD | BPF_DW | BPF_IMM, r, BPF_PSEUDO_MAP_FD, 0, fd); \
	EMIT(0, 0, 0, 0, 0); \
} while (0)
#define STACK(r, offset) do { COPY(r, 10); ADD(r, offset); } while (0)

	CHECK(len >= 8 && len <= 4080);
	CHECK(action == RESERVE || action == DISCARD || len == 8);
	f->len = len;
	MAP(6, f->map);
	COPY(1, 6);
	MOV(2, BPF_RB_PROD_POS);
	CALL(ringbuf_query);
	COPY(7, 0);
	COPY(1, 6);
	if (action == OUTPUT) {
		EMIT(BPF_STX | BPF_MEM | BPF_DW, 10, 7, -8, 0);
		STACK(2, -8);
		MOV(3, len);
		MOV(4, flags);
		CALL(ringbuf_output);
		fail = n;
		EMIT(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 0, 0);
	} else if (action == DYNPTR) {
		MOV(2, len);
		MOV(3, 0);
		STACK(4, -16);
		CALL(ringbuf_reserve_dynptr);
		EMIT(BPF_STX | BPF_MEM | BPF_DW, 10, 7, -24, 0);
		STACK(1, -16);
		MOV(2, 0);
		STACK(3, -24);
		MOV(4, len);
		MOV(5, 0);
		CALL(dynptr_write);
		COPY(7, 0);
		STACK(1, -16);
		MOV(2, flags);
		CALL(ringbuf_submit_dynptr);
		fail = n;
		EMIT(BPF_JMP | BPF_JNE | BPF_K, 7, 0, 0, 0);
	} else {
		MOV(2, len);
		MOV(3, 0);
		CALL(ringbuf_reserve);
		fail = n;
		EMIT(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0);
		COPY(8, 0);
		EMIT(BPF_STX | BPF_MEM | BPF_DW, 8, 7, 0, 0);
		unsigned i = 8;
		for (; i + 4 <= len; i += 4)
			EMIT(BPF_ST | BPF_MEM | BPF_W, 8, 0, i, 0x5a5a5a5a);
		for (; i < len; i++)
			EMIT(BPF_ST | BPF_MEM | BPF_B, 8, 0, i, 0x5a);
		if (action == PAIR) {
			/* Submit the second reservation while the first is busy. */
			COPY(1, 6);
			MOV(2, len);
			MOV(3, 0);
			CALL(ringbuf_reserve);
			EMIT(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5, 0);
			ADD(7, 16);
			EMIT(BPF_STX | BPF_MEM | BPF_DW, 0, 7, 0, 0);
			COPY(1, 0);
			MOV(2, flags);
			CALL(ringbuf_submit);
		}
		COPY(1, 8);
		MOV(2, flags);
		if (action == DISCARD)
			CALL(ringbuf_discard);
		else
			CALL(ringbuf_submit);
	}
	done = n;
	EMIT(BPF_JMP | BPF_JA, 0, 0, 0, 0);
	prog[fail].off = n - fail - 1;
	MAP(1, f->errors);
	EMIT(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0);
	STACK(2, -4);
	CALL(map_lookup_elem);
	EMIT(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0);
	MOV(1, 1);
	EMIT(BPF_STX | BPF_ATOMIC | BPF_W, 0, 1, 0, BPF_ADD);
	prog[done].off = n - done - 1;
	MOV(0, -1);
	prog[n++] = (struct bpf_insn)EXIT_INSN;
	int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, prog, n);
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, expect_jit));
	CHECK(!setsockopt(f->sock[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
	close(fd);
	return 0;
}

static int send_one(struct fixture *f)
{
	char c;
	CHECK(send(f->sock[0], "x", 1, 0) == 1);
	CHECK(recv(f->sock[1], &c, 1, MSG_DONTWAIT) == 1 && c == 'x');
	return 0;
}

static int check_errors(struct fixture *f, unsigned expected)
{
	unsigned key = 0, count;
	union bpf_attr attr = {
		.map_fd = f->errors, .key = (uintptr_t)&key, .value = (uintptr_t)&count,
	};
	CHECK(!bpf(BPF_MAP_LOOKUP_ELEM, &attr) && count == expected);
	return 0;
}

static int check_empty(struct fixture *f)
{
	CHECK(ring__producer_pos(f->ring) == f->pos);
	CHECK(ring__consumer_pos(f->ring) == f->pos);
	CHECK(!memcmp(f->alias, f->alias + f->size, f->size));
	return 0;
}

static int accounting(struct fixture *f)
{
	char path[64], line[128];
	unsigned long long bytes = 0;
	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", f->map);
	FILE *info = fopen(path, "r");
	CHECK(info);
	while (fgets(line, sizeof(line), info))
		if (sscanf(line, "memlock: %llu", &bytes) == 1)
			break;
	fclose(info);
	size_t pages = 3 + 2 * f->size / getpagesize();
	printf("ring capacity=%zu pages=%zu memlock=%llu\n", f->size, pages, bytes);
	CHECK(bytes >= pages * getpagesize() && bytes < (pages + 1) * getpagesize());
	return 0;
}

static int output_check(unsigned size)
{
	struct fixture f;
	CHECK(!setup(&f, size));
	CHECK(!accounting(&f));
	CHECK(!attach(&f, OUTPUT, 8, 0));
	for (int i = 0; i < 32; i++)
		CHECK(!send_one(&f));
	CHECK(ring_buffer__poll(f.manager, 500) == 32);
	CHECK(!check_empty(&f));
	CHECK(!attach(&f, DYNPTR, 8, 0));
	CHECK(!send_one(&f));
	CHECK(ring_buffer__consume(f.manager) == 1);
	CHECK(!check_empty(&f) && !check_errors(&f, 0));
	teardown(&f);
	printf("RB-01 socket output/query/dynptr size=%u OK\n", size);
	return 0;
}

static int event(struct fixture *f, enum action action, unsigned len)
{
	CHECK(!attach(f, action, len, 0));
	CHECK(!send_one(f));
	if (action == DISCARD)
		f->pos += (len + BPF_RINGBUF_HDR_SZ + 7) & ~7UL;
	int want = action == DISCARD ? 0 : action == PAIR ? 2 : 1;
	CHECK(ring_buffer__consume(f->manager) == want);
	CHECK(!check_empty(f));
	return 0;
}

static int wrap_check(void)
{
	struct fixture f;
	CHECK(!setup(&f, 4096));
	for (int i = 0; i < 3; i++) {
		/* Leave just the header at the end, then land exactly on
		 * the boundary. Repeat with a discarded wrapped sample.
		 */
		CHECK(!event(&f, RESERVE, 4080));
		CHECK(!event(&f, i == 1 ? DISCARD : RESERVE, 13));
		CHECK(!event(&f, RESERVE, 4072));
		CHECK(!(f.pos % f.size));
	}
	CHECK(!event(&f, RESERVE, 4072));
	CHECK(!event(&f, RESERVE, 21)); /* split payload, with padding */
	CHECK(!event(&f, RESERVE, 4080)); /* almost a full lap */
	CHECK(!event(&f, PAIR, 8));
	CHECK(!check_errors(&f, 0));
	teardown(&f);
	puts("RB-02 wrap/discard/ordered pair OK");
	return 0;
}

static int wakeup_check(void)
{
	struct fixture f;
	CHECK(!setup(&f, 4096));
	struct pollfd pfd = { .fd = f.map, .events = POLLIN };
	CHECK(!poll(&pfd, 1, 0));
	CHECK(!attach(&f, OUTPUT, 8, BPF_RB_NO_WAKEUP));
	CHECK(!send_one(&f));
	CHECK(ring_buffer__poll(f.manager, 10) == 0);
	CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents & POLLIN);
	CHECK(!attach(&f, OUTPUT, 8, BPF_RB_FORCE_WAKEUP));
	CHECK(!send_one(&f));
	CHECK(ring_buffer__poll(f.manager, 500) == 2);
	CHECK(!check_empty(&f));

	/* Keep one byte free. Each eight-byte event needs a header too. */
	CHECK(!attach(&f, RESERVE, 8, 0));
	for (unsigned i = 0; i < 259; i++)
		CHECK(!send_one(&f));
	CHECK(!check_errors(&f, 4));
	CHECK(ring__avail_data_size(f.ring) == 255 * 16);
	CHECK(ring_buffer__poll(f.manager, 500) == 255);
	CHECK(!check_empty(&f));
	CHECK(!send_one(&f));
	CHECK(ring_buffer__consume(f.manager) == 1);
	CHECK(!check_empty(&f) && !check_errors(&f, 4));
	teardown(&f);
	puts("RB-03 poll/epoll/backpressure OK");
	return 0;
}

static int mappings_check(void)
{
	struct fixture f;
	int rw = PROT_READ | PROT_WRITE, page = getpagesize();
	CHECK(!setup(&f, page));
	CHECK(mmap(NULL, page, rw, MAP_SHARED, f.map, page) == MAP_FAILED && errno == EPERM);
	CHECK(mmap(NULL, 2 * page, rw, MAP_SHARED, f.map, 0) == MAP_FAILED && errno == EPERM);
	CHECK(mmap(NULL, page, PROT_READ, MAP_SHARED, f.map, 4 * page) == MAP_FAILED && errno == EINVAL);
	CHECK(mmap(NULL, 2 * page, PROT_READ, MAP_SHARED, f.map, 3 * page) == MAP_FAILED && errno == EINVAL);
	CHECK(mprotect(f.alias, page, rw) == -1 && errno == EACCES);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		*(volatile unsigned char *)f.alias = 1;
		_exit(1);
	}
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
	CHECK(!attach(&f, OUTPUT, 8, 0));
	close(f.map);
	f.map = -1;
	CHECK(!send_one(&f));
	CHECK(ring_buffer__poll(f.manager, 500) == 1);
	CHECK(!check_empty(&f));
	teardown(&f);
	CHECK(create_ring(1U << 30, 0) == -1 && errno == ENOMEM);
	CHECK(create_ring(page, BPF_F_RB_OVERWRITE) == -1 && errno == EOPNOTSUPP);
	return 0;
}

static int lifetime_check(void)
{
	for (int i = 0; i < 16; i++) {
		struct fixture f;
		struct bpf_map_info info = {};
		CHECK(!setup(&f, 65536));
		union bpf_attr attr = { .info = {
			.bpf_fd = f.map, .info_len = sizeof(info), .info = (uintptr_t)&info,
		} };
		CHECK(!bpf(BPF_OBJ_GET_INFO_BY_FD, &attr) && info.id);
		CHECK(!attach(&f, OUTPUT, 8, BPF_RB_FORCE_WAKEUP));
		CHECK(!send_one(&f));
		/* Drop the socket and FD with an unconsumed notification.
		 * Keep one VMA alive, then wait for the map ID to disappear.
		 */
		close(f.sock[0]);
		close(f.sock[1]);
		close(f.errors);
		close(f.map);
		ring_buffer__free(f.manager);
		attr = (union bpf_attr){ .map_id = info.id };
		int fd = bpf(BPF_MAP_GET_FD_BY_ID, &attr);
		CHECK(fd >= 0);
		close(fd);
		CHECK(!munmap(f.alias, 2 * f.size));
		for (int j = 0; j < 200; j++) {
			fd = bpf(BPF_MAP_GET_FD_BY_ID, &attr);
			if (fd < 0)
				break;
			close(fd);
			usleep(1000);
		}
		CHECK(fd == -1 && errno == ENOENT);
	}
	puts("RB-04 mapping bounds/permissions/lifetime OK");
	return 0;
}

int kwring_checks(int jit)
{
	expect_jit = jit;
	CHECK(!output_check(65536));
	CHECK(!output_check(262144));
	CHECK(!wrap_check());
	CHECK(!wakeup_check());
	CHECK(!mappings_check());
	CHECK(!lifetime_check());
	return 0;
}
