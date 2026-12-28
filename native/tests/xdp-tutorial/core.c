// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include "kwcore.skel.h"
#include "kwinsn.h"

static int field(const struct btf *btf, int id, const char *name, int width)
{
	const struct btf_type *type = btf__type_by_id(btf, id);
	const struct btf_member *m = btf_members(type);
	for (int i = 0; i < btf_vlen(type); i++) {
		if (!strcmp(btf__name_by_offset(btf, m[i].name_off), name)) {
			CHECK(btf__resolve_size(btf, m[i].type) == width);
			return btf_member_bit_offset(type, i) / 8;
		}
	}
	return -1;
}

static int packet(int fd, int repeat)
{
	unsigned char data[64] = { [12] = 0x88, [13] = 0xb6 };
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = data, .data_size_in = sizeof(data),
		    .repeat = repeat);
	CHECK(!bpf_prog_test_run_opts(fd, &opts) && opts.retval == XDP_PASS);
	return 0;
}

static int custom(int jit, int required)
{
	struct btf *b = btf__new_empty();
	CHECK(b);
	int ptr = btf__add_ptr(b, 0);
	CHECK(ptr > 0 && btf__add_struct(b, "task_struct", 24) > 0);
	CHECK(!btf__add_field(b, required ? "other" : "stack", ptr, 128, 0));
	__u32 size;
	const void *data = btf__raw_data(b, &size);
	const char *path = "/run/custom.btf";
	int file = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	CHECK(data && file >= 0 && write(file, data, size) == size);
	close(file);
	btf__free(b);
	char log[4096] = {};
	LIBBPF_OPTS(bpf_object_open_opts, opts, .btf_custom_path = path,
		    .kernel_log_buf = log, .kernel_log_size = sizeof(log));
	struct kwcore *s = kwcore__open_opts(&opts);
	CHECK(s);
	struct bpf_program *p;
	bpf_object__for_each_program(p, s->obj) {
		CHECK(!bpf_program__set_autoload(p, p == s->progs.layout));
	}
	int err = kwcore__load(s);
	if (required) {
		CHECK(err == -EINVAL && bpf_program__fd(s->progs.layout) < 0);
		CHECK(strstr(log, "CO-RE relocation") && strstr(log, "task_struct.stack"));
		printf("D03 required field missing, load rejected %d\n", err);
	} else {
		CHECK(!err);
		int fd = bpf_program__fd(s->progs.layout);
		CHECK(!execution_mode(fd, BPF_PROG_TYPE_XDP, jit) && !packet(fd, 1));
		CHECK(s->bss->offset == 16 && s->bss->width == 8 &&
		      s->bss->pid_offset == -1 && !s->bss->have_file);
		puts("D03 custom BTF stack=16 optional field and type absent OK");
	}
	kwcore__destroy(s);
	CHECK(!unlink(path));
	return 0;
}

static int globals_test(struct kwcore *s, int jit)
{
	struct btf *btf = btf__parse_raw("/sys/kernel/btf/vmlinux");
	CHECK(btf);
	int task = btf__find_by_name_kind(btf, "task_struct", BTF_KIND_STRUCT);
	int func = btf__find_by_name_kind(btf, "bpf_map_get", BTF_KIND_FUNC);
	CHECK(task > 0 && func > 0);
	int stack = field(btf, task, "stack", 8);
	int pid = field(btf, task, "pid", 4);
	__u32 bytes;
	CHECK(stack > 0 && pid > 0 && btf__raw_data(btf, &bytes));
	printf("D02 vmlinux bytes=%u task=%d stack=%d pid=%d bpf_map_get=%d\n",
	       bytes, task, stack, pid, func);
	btf__free(btf);

	void *ro = s->rodata, *rw = s->data, *zero = s->bss;
	CHECK(ro && rw && zero && s->rodata->increment == 5 && s->data->number == 3);
	CHECK(!s->bss->seen && !s->bss->offset);
	s->rodata->increment = 11;
	CHECK(!kwcore__load(s));
	CHECK(ro == s->rodata && rw == s->data && zero == s->bss);
	int fd = bpf_program__fd(s->progs.layout);
	CHECK(!execution_mode(fd, BPF_PROG_TYPE_XDP, jit));
	CHECK(!packet(fd, 1) && s->data->number == 14 && s->bss->seen == 1);
	CHECK(s->bss->offset == stack && s->bss->width == 8 &&
	      s->bss->pid_offset == pid && s->bss->have_file == 1);
	s->data->number = 30;
	CHECK(!packet(fd, 1) && s->data->number == 41 && s->bss->seen == 2);
	int map = bpf_map__fd(s->maps.rodata);
	unsigned key = 0;
	CHECK(bpf_map_update_elem(map, &key, ro, 0) < 0 && errno == EPERM);
	CHECK(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, map, 0) == MAP_FAILED);
	CHECK(mprotect(ro, 4096, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
	puts("D03/D05 CO-RE and skeleton stable globals 3+11=14 30+11=41 frozen OK");
	return 0;
}

static int established(struct kwcore *s, int jit)
{
	const char *cg = "/run/cg";
	CHECK(!mkdir(cg, 0700) && !mount("none", cg, "cgroup2", 0, NULL));
	int group = open(cg, O_RDONLY | O_DIRECTORY), map = bpf_map__fd(s->maps.sockets);
	int prog = bpf_program__fd(s->progs.established);
	CHECK(group >= 0 && !execution_mode(prog, BPF_PROG_TYPE_SOCK_OPS, jit));
	int link = bpf_link_create(prog, group, BPF_CGROUP_SOCK_OPS, NULL);
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(link >= 0 && client >= 0 && server >= 0);
	socklen_t len = sizeof(addr);
	CHECK(!bind(server, (void *)&addr, len) && !listen(server, 1));
	CHECK(!getsockname(server, (void *)&addr, &len) && !connect(client, (void *)&addr, len));
	int peer = accept(server, NULL, NULL), v;
	CHECK(peer >= 0 && !bpf_map_lookup_elem(map, &client, &v) && v == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB);
	CHECK(!bpf_map_lookup_elem(map, &peer, &v) && v == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB);
	CHECK(bpf_map_lookup_elem(map, &server, &v) < 0 && errno == ENOENT);
	close(peer);
	close(client);
	close(server);
	close(link);
	close(group);
	CHECK(!umount(cg) && !rmdir(cg));
	puts("D06 SOCK_OPS active/passive storage and listener isolation OK");
	return 0;
}

static int update_task(int prog, int val)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &val, .ctx_size_in = sizeof(val));
	CHECK(!bpf_prog_test_run_opts(prog, &opts) && !opts.retval);
	return 0;
}

static int tasks(struct kwcore *s, int jit)
{
	int prog = bpf_program__fd(s->progs.task_value), map = bpf_map__fd(s->maps.tasks);
	int self = syscall(SYS_pidfd_open, getpid(), 0), v, status;
	CHECK(self >= 0 && !execution_mode(prog, BPF_PROG_TYPE_SYSCALL, jit));
	CHECK(!update_task(prog, 34) && !bpf_map_lookup_elem(map, &self, &v) && v == 34);
	CHECK(!update_task(prog, 56) && !bpf_map_lookup_elem(map, &self, &v) && v == 56);
	int barrier[2], ready[2];
	char c;
	CHECK(!pipe(barrier) && !pipe(ready));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		close(barrier[1]);
		close(ready[0]);
		int child = syscall(SYS_pidfd_open, getpid(), 0);
		if (child < 0 || !bpf_map_lookup_elem(map, &child, &v) || errno != ENOENT ||
		    update_task(prog, 78) || bpf_map_lookup_elem(map, &child, &v) || v != 78 ||
		    write(ready[1], "r", 1) != 1)
			_exit(1);
		_exit(read(barrier[0], &c, 1) != 0);
	}
	close(barrier[0]);
	close(ready[1]);
	CHECK(read(ready[0], &c, 1) == 1);
	close(ready[0]);
	int child = syscall(SYS_pidfd_open, pid, 0);
	CHECK(child >= 0 && !bpf_map_lookup_elem(map, &child, &v) && v == 78);
	CHECK(!bpf_map_lookup_elem(map, &self, &v) && v == 56);
	close(barrier[1]);
	CHECK(waitpid(pid, &status, 0) == pid && !status);
	/* Native waitpid observes host exit. Wait for the guest to finish
	 * processing UKN_EXIT and unhash its task before checking storage. */
	struct pollfd p = { .fd = child };
	CHECK(poll(&p, 1, 2000) == 1 && (p.revents & POLLHUP));
	CHECK(bpf_map_lookup_elem(map, &child, &v) < 0 && (errno == ESRCH || errno == ENOENT));
	CHECK(!bpf_map_lookup_elem(map, &self, &v) && v == 56);
	CHECK(!update_task(prog, 0) && bpf_map_lookup_elem(map, &self, &v) < 0 && errno == ENOENT);
	close(child);
	close(self);
	puts("D07 current task BTF storage pidfd update/delete and exit OK");
	return 0;
}

static int drop_perfmon(union bpf_attr attr)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct caps[2];
	CHECK(!syscall(SYS_capget, &h, caps));
	caps[CAP_PERFMON / 32].effective &= ~(1u << (CAP_PERFMON % 32));
	caps[CAP_SYS_ADMIN / 32].effective &= ~(1u << (CAP_SYS_ADMIN % 32));
	CHECK(!syscall(SYS_capset, &h, caps));
	/* Still allowed to load ordinary XDP programs. */
	const struct bpf_insn plain[] = { MOV(0,XDP_PASS), EXIT_INSN };
	CHECK(load(BPF_PROG_TYPE_XDP, plain, COUNT(plain)) >= 0);
	CHECK(bpf(BPF_PROG_LOAD, &attr) < 0 && errno == EINVAL);
	const struct bpf_insn task[] = { CALL(get_current_task_btf), MOV(0,XDP_PASS), EXIT_INSN };
	attr.insns = (uintptr_t)task;
	attr.insn_cnt = COUNT(task);
	CHECK(bpf(BPF_PROG_LOAD, &attr) < 0 && errno == EINVAL);
	return 0;
}

static int print_permissions(void)
{
	const struct bpf_insn code[] = {
		ST(10,-4,0x6b6f), REG(1,10), ADD(1,-4), MOV(2,4),
		CALL(trace_printk), MOV(0,XDP_PASS), EXIT_INSN,
	};
	union bpf_attr attr = {
		.prog_type = BPF_PROG_TYPE_XDP, .insns = (uintptr_t)code,
		.insn_cnt = COUNT(code), .license = (uintptr_t)"MIT",
	};
	CHECK(bpf(BPF_PROG_LOAD, &attr) < 0 && errno == EINVAL);
	attr.license = (uintptr_t)"GPL";
	int fd = bpf(BPF_PROG_LOAD, &attr);
	CHECK(fd >= 0);
	close(fd);
	int status;
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(!!drop_perfmon(attr));
	CHECK(waitpid(child, &status, 0) == child && !status);
	return 0;
}

static int debug_test(struct kwcore *s, int jit)
{
	int prog = bpf_program__fd(s->progs.debug_log), status;
	CHECK(!execution_mode(prog, BPF_PROG_TYPE_XDP, jit));
	CHECK(!print_permissions() && !packet(prog, 1));
	CHECK(s->bss->short_len == 11 && s->bss->long_len == 15 && s->bss->bad_format == -EINVAL);
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(!!packet(prog, 128));
	CHECK(!packet(prog, 128));
	CHECK(waitpid(child, &status, 0) == child && !status);

	int log = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	CHECK(log >= 0);
	char buf[4096];
	int small = 0, large = 0, echo = 0;
	for (;;) {
		ssize_t n = read(log, buf, sizeof(buf) - 1);
		if (n < 0 && errno == EAGAIN)
			break;
		CHECK(n > 0);
		buf[n] = 0;
		small += !!strstr(buf, "BPF: kw short 37");
		large += !!strstr(buf, "BPF: kw long 1/2/3/4");
		echo += !!strstr(buf, "BPF: echo_reply: 0");
		CHECK(!strstr(buf, "BPF: kw bad"));
	}
	close(log);
	printf("D04 kmsg echo=%d short=%d long=%d invalid=%d PASS=257\n",
	       echo, small, large, s->bss->bad_format);
	CHECK(echo == 1 && small && large && small + large <= 10);
	return 0;
}

int core_checks(int jit)
{
	struct kwcore *s = kwcore__open();
	CHECK(s && !globals_test(s, jit));
	CHECK(!established(s, jit) && !tasks(s, jit) && !debug_test(s, jit));
	kwcore__destroy(s);
	CHECK(!custom(jit, 0) && !custom(jit, 1));
	int status;
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		/* Leave live mappings and FDs for exit to clean up. */
		s = kwcore__open_and_load();
		if (!s)
			_exit(1);
		s->data->number = 91;
		s->bss->seen = 1;
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child && !status);
	s = kwcore__open_and_load();
	CHECK(s && s->rodata->increment == 5 && s->data->number == 3 && !s->bss->seen);
	kwcore__destroy(s);
	puts("PASS D02-D07 clean skeleton reload");
	return 0;
}
