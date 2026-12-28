// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "kwbpf.h"
#include <errno.h>
#include <sched.h>
#include <bpf/btf.h>
#include <fcntl.h>
#include <stdint.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <bpf/bpf.h>
#include "commands.skel.h"

#define CAPACITY 65536
#define RW (PROT_READ | PROT_WRITE)

struct channel {
	int fd;
	size_t page;
	struct user_ring_buffer *rb;
	volatile uint64_t *consumer, *producer;
	volatile unsigned char *data;
};

static int channel_open(struct channel *c, int fd)
{
	c->fd = fd;
	c->page = getpagesize();
	c->rb = user_ring_buffer__new(fd, NULL);
	CHECK(c->rb);
	c->consumer = mmap(NULL, c->page, PROT_READ, MAP_SHARED, fd, 0);
	c->producer = mmap(NULL, c->page, RW, MAP_SHARED, fd, c->page);
	c->data = mmap(NULL, 2*CAPACITY, RW, MAP_SHARED, fd, 2*c->page);
	CHECK(c->consumer != MAP_FAILED && c->producer != MAP_FAILED && c->data != MAP_FAILED);
	CHECK(!*c->consumer && !*c->producer);
	return 0;
}

static int channel_close(struct channel *c)
{
	user_ring_buffer__free(c->rb);
	CHECK(!munmap((void *)c->consumer, c->page));
	CHECK(!munmap((void *)c->producer, c->page));
	CHECK(!munmap((void *)c->data, 2*CAPACITY));
	return 0;
}

static long long millis(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec*1000LL + t.tv_nsec/1000000;
}

static int producer(void)
{
	struct channel c;
	int fd = bpf_map_create(BPF_MAP_TYPE_USER_RINGBUF, "requests", 0, 0, CAPACITY, NULL);
	CHECK(fd >= 0 && !channel_open(&c, fd));
	CHECK(mmap(NULL, c.page, RW, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EPERM);
	CHECK(mprotect((void *)c.consumer, c.page, RW) == -1 && errno == EACCES);
	CHECK(mmap(NULL, c.page, PROT_READ, MAP_SHARED, fd, 2*c.page + 2*CAPACITY) == MAP_FAILED);
	struct pollfd p = { .fd = fd, .events = POLLOUT };
	CHECK(poll(&p, 1, 0) == 1 && (p.revents & POLLOUT));
	unsigned char *v = user_ring_buffer__reserve(c.rb, 8);
	CHECK(v && *c.producer == 16 && (c.data[3] & 0x80));
	v[0] = 0x51;
	CHECK(c.data[CAPACITY+8] == 0x51);
	c.data[CAPACITY+9] = 0x37;
	CHECK(v[1] == 0x37 && c.data[9] == 0x37);
	user_ring_buffer__submit(c.rb, v);
	CHECK(!c.data[3]);
	v = user_ring_buffer__reserve(c.rb, CAPACITY-24);
	CHECK(v);
	user_ring_buffer__discard(c.rb, v);
	CHECK(c.data[19] == 0x40 && *c.producer == CAPACITY && !*c.consumer);
	CHECK(!poll(&p, 1, 0));
	CHECK(!user_ring_buffer__reserve(c.rb, 8) && errno == ENOSPC);
	long long start = millis();
	CHECK(!user_ring_buffer__reserve_blocking(c.rb, 8, 60) && errno == ENOSPC);
	long long elapsed = millis() - start;
	CHECK(elapsed >= 50 && elapsed < 1500);
	struct bpf_map_info info = {};
	unsigned len = sizeof(info);
	CHECK(!bpf_map_get_info_by_fd(fd, &info, &len));
	close(fd);
	CHECK(c.data[8] == 0x51 && *c.producer == CAPACITY);
	CHECK(!channel_close(&c));
	for (int i = 0; ; i++) {
		fd = bpf_map_get_fd_by_id(info.id);
		if (fd < 0)
			break;
		close(fd);
		CHECK(i < 100);
		usleep(10000);
	}
	CHECK(errno == ENOENT);
	printf("UR01 aliases, permissions, full ENOSPC timeout=%lld ms released OK\n", elapsed);
	return 0;
}

static int pair(int fd, int sockets[2])
{
	CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets));
	CHECK(!setsockopt(sockets[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
	return 0;
}

static int trigger(int sockets[2])
{
	char ch;
	CHECK(send(sockets[0], "x", 1, 0) == 1);
	CHECK(recv(sockets[1], &ch, 1, MSG_DONTWAIT) == 1 && ch == 'x');
	return 0;
}

static int submit(struct channel *c, unsigned seq)
{
	struct { uint32_t seq, value; uint64_t check; } msg = {
		seq, seq * 37, 0x1234567800000000ULL | seq,
	};
	void *p = user_ring_buffer__reserve(c->rb, sizeof(msg));
	CHECK(p);
	memcpy(p, &msg, sizeof(msg));
	user_ring_buffer__submit(c->rb, p);
	return 0;
}

static int discard(struct channel *c, unsigned bytes)
{
	void *p = user_ring_buffer__reserve(c->rb, bytes - 8);
	CHECK(p);
	user_ring_buffer__discard(c->rb, p);
	return 0;
}

static int records(struct commands__bss *b, struct channel *c, int sockets[2])
{
	CHECK(!submit(c, 1) && !trigger(sockets));
	CHECK(b->seen == 1 && b->result == 1 && *c->consumer % CAPACITY == 24);
	for (unsigned left = 16; left; left -= 8) {
		unsigned pad = CAPACITY - (*c->producer % CAPACITY) - left;
		CHECK(!discard(c, pad) && !trigger(sockets));
		CHECK(!b->result && *c->consumer % CAPACITY == CAPACITY - left);
		CHECK(!submit(c, b->seen + 1) && !trigger(sockets));
		CHECK(b->result == 1 && *c->consumer == *c->producer && *c->consumer % CAPACITY == 24 - left);
	}
	CHECK(!submit(c, 4) && !discard(c, 16) && !submit(c, 5) && !submit(c, 6));
	b->stop = 1;
	CHECK(!trigger(sockets) && b->result == 1 && b->seen == 4 && *c->producer - *c->consumer == 64);
	b->stop = 0;
	CHECK(!trigger(sockets) && b->result == 2 && b->seen == 6);
	CHECK(!trigger(sockets) && !b->result && !b->errors && *c->consumer == *c->producer);
	printf("UR02 wrap, last header, discard and stop drains=1/2/0 seq=%d pos=%llu OK\n",
	       b->seen, (unsigned long long)*c->consumer);
	return 0;
}

static int malformed(struct commands__bss *b, struct channel *c, int sockets[2])
{
	uint64_t pos = *c->consumer;
	volatile uint32_t *header = (void *)(c->data + pos % CAPACITY);
	void *v = user_ring_buffer__reserve(c->rb, 8);
	CHECK(v && !trigger(sockets) && !b->result && *c->consumer == pos);
	user_ring_buffer__discard(c->rb, v);
	*c->producer = pos + 15;
	CHECK(!trigger(sockets) && b->result == -EINVAL && *c->consumer == pos);
	*c->producer = pos + 16;
	*header = 9;
	CHECK(!trigger(sockets) && b->result == -EINVAL && *c->consumer == pos);
	*c->producer = pos + CAPACITY + 8;
	*header = CAPACITY;
	CHECK(!trigger(sockets) && b->result == -E2BIG && *c->consumer == pos);
	*c->producer = pos + 16;
	*header = BPF_RINGBUF_DISCARD_BIT | 8;
	b->flags = 4;
	CHECK(!trigger(sockets) && b->result == -EINVAL && *c->consumer == pos);
	b->flags = 0;
	CHECK(!trigger(sockets) && !b->result && *c->consumer == pos + 16 && b->seen == 6);
	puts("UR03 busy record, invalid alignment/length/flags EINVAL, oversize E2BIG OK");
	return 0;
}

static int wait_ok(pid_t pid)
{
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && !status);
	return 0;
}

static int wakeups(struct commands__bss *b, struct channel *c, int sockets[2])
{
	int ep = epoll_create1(0);
	struct epoll_event event = { .events = EPOLLOUT | EPOLLET };
	CHECK(!discard(c, CAPACITY));
	CHECK(ep >= 0 && !epoll_ctl(ep, EPOLL_CTL_ADD, c->fd, &event));
	CHECK(!epoll_wait(ep, &event, 1, 0));
	b->flags = BPF_RB_NO_WAKEUP;
	CHECK(!trigger(sockets) && !b->result && *c->consumer == *c->producer);
	int quiet = epoll_wait(ep, &event, 1, 50);
	printf("UR03 quiet=%d events=%x flags=%d\n", quiet, event.events, b->flags);
	CHECK(!quiet);
	b->flags = BPF_RB_FORCE_WAKEUP;
	CHECK(!trigger(sockets) && !b->result);
	CHECK(epoll_wait(ep, &event, 1, 1000) == 1 && (event.events & EPOLLOUT));
	close(ep);
	b->flags = 0;
	CHECK(!discard(c, CAPACITY));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		usleep(60000);
		_exit(!!trigger(sockets));
	}
	long long start = millis();
	void *v = user_ring_buffer__reserve_blocking(c->rb, 8, 2000);
	long long elapsed = millis() - start;
	CHECK(v && elapsed >= 30 && elapsed < 1500);
	user_ring_buffer__discard(c->rb, v);
	CHECK(!wait_ok(pid) && !trigger(sockets) && !b->result && *c->producer == *c->consumer);
	printf("UR03 EPOLLOUT no/force/default wake elapsed=%lld ms OK\n", elapsed);
	return 0;
}

static int setting(const char *path, const char *value)
{
	int fd = open(path, O_WRONLY);
	ssize_t len = strlen(value);
	CHECK(fd >= 0 && write(fd, value, len) == len);
	return close(fd);
}

#define CPU_ROOT "/run/cpus"
#define FIRST CPU_ROOT "/first"
#define SECOND CPU_ROOT "/second"

static int split_cpus(void)
{
	/* Pin guest tasks even when the calling processes are native
	 * and their host scheduler is independent of the VM. */
	CHECK(!mkdir(CPU_ROOT, 0700) && !mount("none", CPU_ROOT, "cgroup2", 0, NULL));
	CHECK(!setting(CPU_ROOT "/cgroup.subtree_control", "+cpuset"));
	CHECK(!mkdir(FIRST, 0700) && !mkdir(SECOND, 0700));
	CHECK(!setting(FIRST "/cpuset.cpus", "0") && !setting(SECOND "/cpuset.cpus", "1"));
	CHECK(!setting(FIRST "/cgroup.procs", "0"));
	return 0;
}

static int join_cpus(void)
{
	CHECK(!setting(CPU_ROOT "/cgroup.procs", "0"));
	CHECK(!rmdir(FIRST) && !rmdir(SECOND));
	CHECK(!setting(CPU_ROOT "/cgroup.subtree_control", "-cpuset"));
	CHECK(!umount(CPU_ROOT) && !rmdir(CPU_ROOT));
	return 0;
}

static int contention(struct commands *s, struct channel *c, int sockets[2])
{
	int cpus = sysconf(_SC_NPROCESSORS_CONF);
	struct commands__bss *b = s->bss;
	CHECK(cpus == 1 || cpus == 2);
	if (cpus == 1)
		return 0;
	int other[2];
	CHECK(!pair(bpf_program__fd(s->progs.drain), other));
	CHECK(!submit(c, 7));
	CHECK(!split_cpus());
	b->hold = 1;
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid)
		_exit(setting(SECOND "/cgroup.procs", "0") || trigger(other));
	long long start = millis();
	while (!__atomic_load_n(&b->entered, __ATOMIC_ACQUIRE)) {
		CHECK(millis() - start < 2000);
		sched_yield();
	}
	CHECK(!trigger(sockets) && !wait_ok(pid) && !join_cpus());
	printf("UR03 SMP busy=%d seen=%d hold=%d owner=%d contender=%d\n",
	       b->busy, b->seen, b->hold, b->owner_cpu, b->contender_cpu);
	CHECK(b->owner_cpu == 1 && !b->contender_cpu);
	CHECK(b->busy == 1 && !b->hold && b->seen == 7 && b->result == 1 && !b->errors);
	CHECK(!submit(c, 8) && !trigger(sockets) && b->seen == 8 && b->result == 1 && !b->errors);
	close(other[0]);
	close(other[1]);
	puts("UR03 SMP EBUSY and recovery OK");
	return 0;
}

static int drain_test(struct commands *s)
{
	struct channel c;
	int sockets[2];
	int fd = bpf_program__fd(s->progs.drain);
	CHECK(!channel_open(&c, bpf_map__fd(s->maps.requests)) && !pair(fd, sockets));
	/* Check for suppressed notifications before any earlier irq_work can be pending. */
	CHECK(!wakeups(s->bss, &c, sockets));
	CHECK(!discard(&c, CAPACITY - 16) && !trigger(sockets));
	CHECK(!records(s->bss, &c, sockets) && !malformed(s->bss, &c, sockets));
	CHECK(!contention(s, &c, sockets));
	close(sockets[0]);
	close(sockets[1]);
	CHECK(!channel_close(&c));
	return 0;
}

static int test_run(struct bpf_program *p, unsigned action)
{
	unsigned char frame[64] = { [12] = 8 };
	uint32_t words[] = { 0x12344567, 0x76543210 };
	memcpy(frame+14, words, sizeof(words));
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = frame, .data_size_in = sizeof(frame));
	CHECK(!bpf_prog_test_run_opts(bpf_program__fd(p), &opts) && opts.retval == action);
	return 0;
}

static int invalid_kfunc(const struct btf *btf, const char *name, int type, const char *license,
			 const char *reason)
{
	int id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);
	struct bpf_insn insns[] = {
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 0),
		INSN(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
		INSN(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16),
		INSN(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_KFUNC_CALL, 0, id),
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
		INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
	};
	char log[8192] = {};
	LIBBPF_OPTS(bpf_prog_load_opts, opts, .log_buf = log, .log_size = sizeof(log));
	CHECK(id > 0);
	int fd = bpf_prog_load(type, NULL, license, insns, COUNT(insns), &opts);
	printf("J01 %s type=%d license=%s fd=%d log=%.300s\n", name, type, license, fd, log);
	CHECK(fd < 0 && strstr(log, reason));
	return 0;
}

static int packets(struct commands *s)
{
	CHECK(!test_run(s->progs.read_frame, XDP_PASS) && !test_run(s->progs.read_skb, 0));
	for (int i = 0; i < 2; i++)
		CHECK(s->bss->summary[i] == (0x12344567 ^ 0x76543210));
	struct btf *btf = btf__parse_raw("/sys/kernel/btf/vmlinux");
	CHECK(btf);
	CHECK(!invalid_kfunc(btf, "bpf_dynptr_from_xdp", BPF_PROG_TYPE_SOCKET_FILTER, "GPL", "not allowed"));
	CHECK(!invalid_kfunc(btf, "bpf_map_get", BPF_PROG_TYPE_XDP, "GPL", "not allowed"));
	CHECK(!invalid_kfunc(btf, "bpf_dynptr_from_xdp", BPF_PROG_TYPE_XDP, "MIT", "non-GPL"));
	btf__free(btf);
	puts("J01 XDP and TC dynptr digest and three rejections OK");
	return 0;
}

static int address(int fd, int target, int server)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	strcpy(addr.sun_path, target ? "/run/new" : "/run/old");
	socklen_t len = offsetof(struct sockaddr_un, sun_path) + strlen(addr.sun_path) + 1;
	if (!server)
		return connect(fd, (void *)&addr, len);
	CHECK(!bind(fd, (void *)&addr, len) && !listen(fd, 1));
	return 0;
}

static int redirect_unix(struct commands *s, int group)
{
	struct pollfd p[2];
	for (int i = 0; i < 2; i++) {
		p[i].fd = socket(AF_UNIX, SOCK_STREAM, 0);
		p[i].events = POLLIN;
		CHECK(p[i].fd >= 0 && !address(p[i].fd, i, 1));
	}
	int link = bpf_link_create(bpf_program__fd(s->progs.rewrite), group, BPF_CGROUP_UNIX_CONNECT, NULL);
	CHECK(link >= 0);
	for (int i = 1; i >= 0; i--) {
		int fd = socket(AF_UNIX, SOCK_STREAM, 0);
		s->bss->bad_len = s->bss->rewritten = 1;
		CHECK(fd >= 0 && !address(fd, 0, 0));
		CHECK(poll(p, 2, 1000) == 1 && (p[i].revents & POLLIN));
		int peer = accept(p[i].fd, NULL, NULL);
		CHECK(peer >= 0);
		if (i) {
			CHECK(s->bss->bad_len == -EINVAL && !s->bss->rewritten);
			close(link);
		} else {
			CHECK(s->bss->bad_len == 1 && s->bss->rewritten == 1);
		}
		close(peer);
		close(fd);
	}
	close(p[0].fd);
	close(p[1].fd);
	CHECK(!unlink("/run/old") && !unlink("/run/new"));
	puts("J02 UNIX length EINVAL, rewrite and detach OK");
	return 0;
}

/* Native callers have a separate host PID. Get the child task ID
 * from the TC program in its guest execution context.
 */
static int exit_race(struct commands *s)
{
	int start[2], ready[2];
	char ch;
	CHECK(!pipe(start) && !pipe(ready));
	struct commands__bss *b = s->bss;
	struct bpf_program *prog = s->progs.references;
	b->pid = 0;
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		close(start[1]);
		close(ready[0]);
		if (test_run(prog, 0) || !b->has_task || write(ready[1], "y", 1) != 1)
			_exit(1);
		_exit(read(start[0], &ch, 1) != 0);
	}
	close(ready[1]);
	close(start[0]);
	CHECK(read(ready[0], &ch, 1) == 1 && b->pid > 1);
	close(ready[0]);
	int child = syscall(SYS_pidfd_open, pid, 0);
	CHECK(child >= 0 && !test_run(prog, 0) && b->has_task);
	close(start[1]);
	for (int i = 0; i < 32; i++)
		CHECK(!test_run(prog, 0));
	CHECK(!wait_ok(pid));
	struct pollfd done = { .fd = child };
	CHECK(poll(&done, 1, 2000) == 1 && (done.revents & POLLHUP));
	CHECK(!test_run(prog, 0) && !b->has_task);
	close(child);
	puts("J03 task exit and 32 concurrent lookups OK");
	return 0;
}

static int unload(struct commands *s)
{
	struct bpf_prog_info info = {};
	struct bpf_map_info map = {};
	unsigned len = sizeof(info);
	CHECK(!bpf_prog_get_info_by_fd(bpf_program__fd(s->progs.references), &info, &len));
	len = sizeof(map);
	CHECK(!bpf_map_get_info_by_fd(bpf_map__fd(s->maps.requests), &map, &len));
	commands__destroy(s);
	for (int i = 0; i < 200; i++) {
		int prog = bpf_prog_get_fd_by_id(info.id);
		CHECK(prog >= 0 || errno == ENOENT);
		int fd = bpf_map_get_fd_by_id(map.id);
		CHECK(fd >= 0 || errno == ENOENT);
		if (fd < 0 && prog < 0) {
			puts("UR03/J03 ring and program IDs released OK");
			return 0;
		}
		if (prog >= 0)
			close(prog);
		if (fd >= 0)
			close(fd);
		usleep(10000);
	}
	return -1;
}

static int storage(struct commands *s)
{
	struct commands__bss *b = s->bss;
	struct bpf_program *p = s->progs.references;
	CHECK(!mkdir("/run/cgroups", 0700) && !mount("none", "/run/cgroups", "cgroup2", 0, NULL));
	int root = open("/run/cgroups", O_RDONLY | O_DIRECTORY);
	CHECK(root >= 0 && !redirect_unix(s, root));
	CHECK(!mkdir("/run/cgroups/child", 0700));
	int group = open("/run/cgroups/child", O_RDONLY | O_DIRECTORY);
	int map = bpf_map__fd(s->maps.groups);
	struct stat st;
	CHECK(group >= 0 && !fstat(group, &st));
	b->cgid = st.st_ino;
	b->pid = 1;
	uint64_t value = 0;
	CHECK(!test_run(p, 0));
	printf("J03 cgid=%llu group=%d task=%d\n", (unsigned long long)b->cgid, b->has_group, b->has_task);
	CHECK(b->has_group && b->has_task);
	CHECK(!bpf_map_lookup_elem(map, &group, &value) && value == 37);
	value = 5;
	CHECK(!bpf_map_update_elem(map, &group, &value, BPF_EXIST) && !test_run(p, 0));
	CHECK(!bpf_map_lookup_elem(map, &group, &value) && value == 42);
	b->erase = 1;
	b->removed = -1;
	CHECK(!test_run(p, 0) && !b->removed);
	CHECK(bpf_map_lookup_elem(map, &group, &value) < 0 && errno == ENOENT);
	b->cgid = ~0ULL;
	b->pid = 0x7fffffff;
	CHECK(!test_run(p, 0) && !b->has_task && !b->has_group);
	CHECK(!exit_race(s));
	close(group);
	close(root);
	CHECK(!rmdir("/run/cgroups/child") && !umount("/run/cgroups") && !rmdir("/run/cgroups"));
	puts("J03 cgroup storage 37/42/delete and task lookup/release OK");
	return 0;
}

static int reject(const char *name, const char *expected)
{
	char log[16384] = {};
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_buf = log, .kernel_log_size = sizeof(log));
	struct commands *s = commands__open_opts(&opts);
	CHECK(s);
	struct bpf_program *p, *target = bpf_object__find_program_by_name(s->obj, name);
	CHECK(target);
	bpf_object__for_each_program(p, s->obj)
		CHECK(!bpf_program__set_autoload(p, p == target));
	int err = commands__load(s);
	printf("JIT gate %s err=%d log=%.160s\n", name, err, strstr(log, expected) ?: log);
	CHECK(err < 0 && bpf_program__fd(target) < 0 && strstr(log, expected));
	commands__destroy(s);
	return 0;
}

static int programmed(struct commands *s)
{
	struct bpf_program *p;
	bpf_object__for_each_program(p, s->obj) {
		if (p == s->progs.missing_release)
			continue;
		CHECK(!execution_mode(bpf_program__fd(p), bpf_program__type(p), 1));
	}
	return 0;
}

static int disabled(void)
{
	const char *kfunc = "JIT is required for calling kernel function";
	CHECK(!reject("drain", "callbacks are not allowed"));
	CHECK(!reject("read_frame", kfunc) && !reject("read_skb", kfunc));
	CHECK(!reject("rewrite", kfunc) && !reject("references", kfunc));
	return 0;
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	CHECK(!producer());
	if (argc > 1 && !strcmp(argv[1], "jit")) {
		struct commands *s = commands__open_and_load();
		CHECK(s && !programmed(s));
		CHECK(!drain_test(s));
		CHECK(!packets(s) && !storage(s));
		CHECK(!reject("missing_release", "Unreleased reference"));
		const char *enable = "/proc/sys/net/core/bpf_jit_enable";
		CHECK(!setting(enable, "0") && !disabled());
		s->bss->summary[0] = 0;
		CHECK(!test_run(s->progs.read_frame, XDP_PASS));
		CHECK(s->bss->summary[0] == (0x12344567 ^ 0x76543210));
		CHECK(!execution_mode(bpf_program__fd(s->progs.read_frame), BPF_PROG_TYPE_XDP, 1));
		CHECK(!setting(enable, "1") && !unload(s));
		puts("J01 runtime disable kept existing JIT and rejected new loads OK");
	} else {
		CHECK(!disabled());
	}
	puts("PASS user ring and kfunc");
	return 0;
}
