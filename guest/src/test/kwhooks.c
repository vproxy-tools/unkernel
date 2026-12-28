/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Exercise the same hooks in kwemu and in a Linux native process. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/netfilter.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <linux/tc_act/tc_bpf.h>
#include "kwbpf.h"
#include "kwroute.h"

#define MOV(r,v) INSN(BPF_ALU64 | BPF_MOV | BPF_K, r, 0, 0, v)
#define REG(r,s) INSN(BPF_ALU64 | BPF_MOV | BPF_X, r, s, 0, 0)
#define ADD(r,v) INSN(BPF_ALU64 | BPF_ADD | BPF_K, r, 0, 0, v)
#define CALL(fn) INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_##fn)
#define MAP(r,fd) INSN(BPF_LD | BPF_DW | BPF_IMM, r, BPF_PSEUDO_MAP_FD, 0, fd), INSN(0,0,0,0,0)
#define ST(r,o,v) INSN(BPF_ST | BPF_MEM | BPF_W, r, 0, o, v)
#define LD(r,s,o) INSN(BPF_LDX | BPF_MEM | BPF_W, r, s, o, 0)
#define STX(r,s,o) INSN(BPF_STX | BPF_MEM | BPF_W, r, s, o, 0)
#define JEQ(r,v,n) INSN(BPF_JMP | BPF_JEQ | BPF_K, r, 0, n, v)
#define KEY(k) ST(10,-4,k), REG(2,10), ADD(2,-4)
#define LOOKUP(m,k) KEY(k), MAP(1,m), CALL(map_lookup_elem)
#define HIT(m,k) LOOKUP(m,k), JEQ(0,0,2), MOV(1,1), \
	INSN(BPF_STX | BPF_W | BPF_ATOMIC, 0, 1, 0, BPF_ADD)

static int use_jit;

static int program(int type, int hook, const struct bpf_insn *insns, int len)
{
	int fd = load_hook(type, hook, insns, len);
	CHECK(fd >= 0 && !execution_mode(fd, type, use_jit));
	return fd;
}

static int constant(int type, int hook, int result)
{
	const struct bpf_insn insns[] = { MOV(0,result), EXIT_INSN };
	return program(type, hook, insns, COUNT(insns));
}

static int create(int type, int size, int count)
{
	union bpf_attr attr = {
		.map_type = type, .key_size = 4, .value_size = size, .max_entries = count,
	};
	return bpf(BPF_MAP_CREATE, &attr);
}

static int elem(int cmd, int fd, unsigned key, void *value)
{
	union bpf_attr a = { .map_fd = fd, .key = (uintptr_t)&key, .value = (uintptr_t)value };
	return bpf(cmd, &a);
}

static int value(int fd, int key)
{
	int v;
	CHECK(!elem(BPF_MAP_LOOKUP_ELEM, fd, key, &v));
	return v;
}

static int write_text(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY);
	CHECK(fd >= 0);
	CHECK(write(fd, s, strlen(s)) == (ssize_t)strlen(s));
	return close(fd);
}

static int loopback(void)
{
	struct ifreq req = { .ifr_name = "lo" };
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0 && !ioctl(fd, SIOCGIFFLAGS, &req));
	req.ifr_flags |= IFF_UP;
	CHECK(!ioctl(fd, SIOCSIFFLAGS, &req));
	return close(fd);
}

static int lifecycle(void)
{
	CHECK(!mkdir("/tmp/bpf", 0700) && !mount("none", "/tmp/bpf", "bpf", 0, NULL));
	for (int prog = 0; prog < 2; prog++) {
		int fd = prog ? constant(BPF_PROG_TYPE_SOCKET_FILTER, 0, 12) :
				create(BPF_MAP_TYPE_HASH, 4, 1);
		int copy = dup(fd);
		CHECK(fd >= 0 && copy >= 0 && !close(fd));
		union { struct bpf_prog_info p; struct bpf_map_info m; } info = {};
		union bpf_attr a = { .info = { .bpf_fd = copy, .info = (uintptr_t)&info,
			.info_len = prog ? sizeof(info.p) : sizeof(info.m) } };
		CHECK(!bpf(BPF_OBJ_GET_INFO_BY_FD, &a));
		uint32_t id = prog ? info.p.id : info.m.id;
		const char *path = "/tmp/bpf/item";
		a = (union bpf_attr){ .pathname = (uintptr_t)path };
		CHECK(id && bpf(BPF_OBJ_GET, &a) == -1 && errno == ENOENT);
		a.bpf_fd = copy;
		CHECK(!bpf(BPF_OBJ_PIN, &a) && !close(copy));
		a.bpf_fd = 0;
		fd = bpf(BPF_OBJ_GET, &a);
		CHECK(fd >= 0 && !unlink(path));
		CHECK(bpf(BPF_OBJ_GET, &a) == -1 && errno == ENOENT);
		int cmd = prog ? BPF_PROG_GET_FD_BY_ID : BPF_MAP_GET_FD_BY_ID;
		a = (union bpf_attr){ .map_id = id };
		copy = bpf(cmd, &a);
		CHECK(copy >= 0 && !close(copy) && !close(fd));
		for (int i = 0; i < 100; i++) {
			usleep(1000);
			fd = bpf(cmd, &a);
			if (fd < 0)
				break;
			close(fd);
		}
		CHECK(fd == -1 && errno == ENOENT);
	}
	CHECK(!umount("/tmp/bpf"));
	int status;
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(!setuid(65534) && create(BPF_MAP_TYPE_ARRAY, 4, 1) == -1 && errno == EPERM ? 0 : 1);
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	puts("B01 pin, get, unlink, last reference and privilege OK");
	return 0;
}

static int filters(int packet)
{
	struct sockaddr_ll ll = { .sll_family = AF_PACKET, .sll_ifindex = if_nametoindex("lo"),
				  .sll_protocol = htons(0x88b6) };
	struct sockaddr_in in = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct sockaddr *addr = packet ? (void *)&ll : (void *)&in;
	socklen_t len = packet ? sizeof(ll) : sizeof(in);
	int fd = packet ? socket(AF_PACKET, SOCK_RAW, ll.sll_protocol) : socket(AF_INET, SOCK_DGRAM, 0);
	int tx = packet ? socket(AF_PACKET, SOCK_RAW, 0) : socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0 && tx >= 0 && !bind(fd, addr, len));
	if (!packet)
		CHECK(!getsockname(fd, addr, &len));
	unsigned char buf[64], data[64] = { [12] = 0x88, [13] = 0xb6 };
	for (unsigned i = 14; i < sizeof(data); i++)
		data[i] = i;
	int limits[] = { 128, 32, 0, 40, 0, 128 };
	for (unsigned i = 0; i < COUNT(limits); i++) {
		int limit = limits[i];
		if (i < 3) {
			int prog = constant(BPF_PROG_TYPE_SOCKET_FILTER, 0, limit);
			CHECK(prog >= 0 && !setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog)));
			close(prog);
		} else if (i < 5) {
			struct sock_filter f[] = { BPF_STMT(BPF_RET | BPF_K, limit) };
			struct sock_fprog p = { .len = COUNT(f), .filter = f };
			CHECK(!setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof(p)));
		} else {
			CHECK(!setsockopt(fd, SOL_SOCKET, SO_DETACH_FILTER, &limit, sizeof(limit)));
		}
		data[14] = i;
		CHECK(sendto(tx, data, sizeof(data), 0, addr, len) == sizeof(data));
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		CHECK(poll(&pfd, 1, limit ? 300 : 5) == !!limit);
		if (limit) {
			int want = limit > 64 ? 64 : limit - (packet ? 0 : 8);
			CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == want && !memcmp(buf, data, want));
		}
	}
	close(tx);
	close(fd);
	printf("B03 %s eBPF and cBPF replace, trim, drop and detach OK\n", packet ? "AF_PACKET" : "UDP");
	return 0;
}

static int maps(int native)
{
	cpu_set_t mask, single;
	CHECK(!sched_getaffinity(0, sizeof(mask), &mask));
	int cpus = native ? 1 : CPU_COUNT(&mask);
	int types[] = { BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_PERCPU_ARRAY };
	for (unsigned t = 0; t < COUNT(types); t++) {
		int per = types[t] == BPF_MAP_TYPE_PERCPU_ARRAY;
		uint64_t data[64] = {};
		int m = create(types[t], 4, 1), pair[2];
		CHECK(m >= 0 && cpus >= 1 && cpus <= 2 && !socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
		CHECK(!elem(BPF_MAP_UPDATE_ELEM, m, 0, data));
		const struct bpf_insn f[] = {
			LOOKUP(m,0), JEQ(0,0,12), LD(6,0,0), ADD(6,1), STX(10,6,-8),
			KEY(0), REG(3,10), ADD(3,-8), MOV(4,0), MAP(1,m), CALL(map_update_elem),
			MOV(0,1), EXIT_INSN,
		};
		int fd = program(BPF_PROG_TYPE_SOCKET_FILTER, 0, f, COUNT(f));
		CHECK(fd >= 0 && !setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
		for (int i = 0; i < cpus; i++) {
			if (!native) {
				CPU_ZERO(&single);
				CPU_SET(i, &single);
				CHECK(!sched_setaffinity(0, sizeof(single), &single));
			}
			for (int j = 0; j <= i; j++) {
				char c;
				CHECK(send(pair[0], "a", 1, 0) == 1 && recv(pair[1], &c, 1, MSG_DONTWAIT) == 1);
			}
		}
		if (!native)
			CHECK(!sched_setaffinity(0, sizeof(mask), &mask));
		CHECK(!elem(BPF_MAP_LOOKUP_ELEM, m, 0, data));
		if (per && !native)
			CHECK(data[0] == 1 && data[1] == (cpus == 2 ? 2 : 0));
		CHECK(data[0] + data[1] == (cpus == 2 ? 3 : 1));
		close(fd);
		close(pair[0]);
		close(pair[1]);
		close(m);
	}
	int n = create(BPF_MAP_TYPE_ARRAY, 4, 1), table = create(BPF_MAP_TYPE_PROG_ARRAY, 4, 1);
	CHECK(n >= 0 && table >= 0);
	const struct bpf_insn f[] = {
		REG(6,1), HIT(n,0), REG(1,6), MAP(2,table), MOV(3,0), CALL(tail_call), MOV(0,5), EXIT_INSN,
	};
	int fd = program(BPF_PROG_TYPE_SOCKET_FILTER, 0, f, COUNT(f));
	int target = constant(BPF_PROG_TYPE_SOCKET_FILTER, 0, 3), pair[2];
	CHECK(fd >= 0 && target >= 0 && !socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
	CHECK(!setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
	int expect[] = { 5, 3, 5, 5 };
	for (unsigned i = 0; i < COUNT(expect); i++) {
		char buf[8];
		if (i == 1 || i == 2)
			CHECK(!elem(BPF_MAP_UPDATE_ELEM, table, 0, i == 1 ? &target : &fd));
		if (i == 3)
			CHECK(!elem(BPF_MAP_DELETE_ELEM, table, 0, NULL));
		CHECK(send(pair[0], "abcdefgh", 8, 0) == 8);
		CHECK(recv(pair[1], buf, 8, MSG_DONTWAIT) == expect[i]);
	}
	int calls = value(n, 0);
	printf("B02 maps, tail replacement and recursion calls=%d cpus=%d\n", calls, cpus);
	CHECK(calls == 4 + 33);
	close(pair[0]);
	close(pair[1]);
	close(target);
	close(fd);
	close(table);
	close(n);
	return 0;
}

static int group, hits;

static int attach_link(int target, int hook, int prog)
{
	union bpf_attr a = { .link_create = {
		.prog_fd = prog, .target_fd = target, .attach_type = hook,
	} };
	int link = bpf(BPF_LINK_CREATE, &a);
	close(prog);
	CHECK(link >= 0);
	return link;
}

static int counted(int type, int hook, int key, int ret)
{
	const struct bpf_insn f[] = { HIT(hits,key), MOV(0,ret), EXIT_INSN };
	int fd = program(type, hook, f, COUNT(f));
	CHECK(fd >= 0);
	return attach_link(group, hook, fd);
}

#define CG "/tmp/cg"
#define PARENT CG "/parent"
#define CHILD PARENT "/child"

static int devices(int parent)
{
	/* The container allowlist permits only character device 1:3. */
	const struct bpf_insn rule[] = {
		LD(2,1,offsetof(struct bpf_cgroup_dev_ctx, major)),
		LD(3,1,offsetof(struct bpf_cgroup_dev_ctx, minor)),
		MOV(0,0), JEQ(2,1,1), EXIT_INSN, JEQ(3,3,1), EXIT_INSN,
		MOV(0,1), EXIT_INSN,
	};
	int fd = program(BPF_PROG_TYPE_CGROUP_DEVICE, BPF_CGROUP_DEVICE, rule, COUNT(rule));
	CHECK(fd >= 0);
	union bpf_attr a = {
		.target_fd = parent, .attach_bpf_fd = fd, .attach_type = BPF_CGROUP_DEVICE,
		.attach_flags = BPF_F_ALLOW_MULTI,
	};
	CHECK(!bpf(BPF_PROG_ATTACH, &a));
	uint32_t id = 0;
	union bpf_attr q = { .query = {
		.target_fd = group, .attach_type = BPF_CGROUP_DEVICE,
		.query_flags = BPF_F_QUERY_EFFECTIVE, .prog_ids = (uintptr_t)&id, .count = 1,
	} };
	CHECK(!bpf(BPF_PROG_QUERY, &q) && q.query.count == 1 && id);
	int dev = open("/dev/null", O_WRONLY);
	CHECK(dev >= 0 && !close(dev));
	CHECK(open("/tmp/zero", O_RDONLY) == -1 && errno == EPERM);
	a.attach_flags = 0;
	CHECK(!bpf(BPF_PROG_DETACH, &a));
	CHECK(!bpf(BPF_PROG_QUERY, &q) && !q.query.count);
	dev = open("/tmp/zero", O_RDONLY);
	CHECK(dev >= 0 && !close(dev));
	close(fd);
	puts("B05 inherited container device allowlist and effective query OK");
	return 0;
}

union address {
	struct sockaddr sa;
	struct sockaddr_in v4;
	struct sockaddr_in6 v6;
};

static union address local(int family, int port)
{
	if (family == AF_INET6)
		return (union address){ .v6 = { .sin6_family = family, .sin6_port = htons(port),
						  .sin6_addr = IN6ADDR_LOOPBACK_INIT } };
	return (union address){ .v4 = { .sin_family = family, .sin_port = htons(port),
					 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) } };
}

static int rewrite(int hook, int port, int key)
{
	const struct bpf_insn f[] = {
		ST(1,offsetof(struct bpf_sock_addr, user_port),htons(port)),
		HIT(hits,key), MOV(0,1), EXIT_INSN,
	};
	int fd = program(BPF_PROG_TYPE_CGROUP_SOCK_ADDR, hook, f, COUNT(f));
	CHECK(fd >= 0);
	return attach_link(group, hook, fd);
}

static int addresses(int family, int type)
{
	int six = family == AF_INET6, tcp = type == SOCK_STREAM;
	int bind_hook = six ? BPF_CGROUP_INET6_BIND : BPF_CGROUP_INET4_BIND;
	int post = six ? BPF_CGROUP_INET6_POST_BIND : BPF_CGROUP_INET4_POST_BIND;
	int conn = six ? BPF_CGROUP_INET6_CONNECT : BPF_CGROUP_INET4_CONNECT;
	int peer = six ? BPF_CGROUP_INET6_GETPEERNAME : BPF_CGROUP_INET4_GETPEERNAME;
	int name = six ? BPF_CGROUP_INET6_GETSOCKNAME : BPF_CGROUP_INET4_GETSOCKNAME;
	int send_hook = six ? BPF_CGROUP_UDP6_SENDMSG : BPF_CGROUP_UDP4_SENDMSG;
	int recv_hook = six ? BPF_CGROUP_UDP6_RECVMSG : BPF_CGROUP_UDP4_RECVMSG;
	int sock = BPF_PROG_TYPE_CGROUP_SOCK, addr = BPF_PROG_TYPE_CGROUP_SOCK_ADDR;
	union address a = local(family, 0), out;
	socklen_t len = six ? sizeof(a.v6) : sizeof(a.v4);
	int port = 31000 + six * 10 + tcp;
	int zero = 0;
	for (int i = 0; i < 10; i++)
		CHECK(!elem(BPF_MAP_UPDATE_ELEM, hits, i, &zero));
	int link = counted(sock, BPF_CGROUP_INET_SOCK_CREATE, 0, 0);
	CHECK(link >= 0 && socket(family, type, 0) == -1 && errno == EPERM);
	close(link);
	int release = counted(sock, BPF_CGROUP_INET_SOCK_RELEASE, 1, 1);
	int server = socket(family, type, 0), client = socket(family, type, 0);
	CHECK(server >= 0 && client >= 0 && release >= 0);
	link = counted(addr, bind_hook, 2, 0);
	CHECK(link >= 0 && bind(server, &a.sa, len) == -1 && errno == EPERM);
	close(link);
	link = counted(sock, post, 3, 0);
	CHECK(link >= 0 && bind(server, &a.sa, len) == -1 && errno == EPERM);
	close(link);
	link = rewrite(bind_hook, port, 4);
	CHECK(link >= 0 && !bind(server, &a.sa, len));
	close(link);
	CHECK(!getsockname(server, &out.sa, &len) && out.v4.sin_port == htons(port));
	link = rewrite(name, port + 1, 5);
	CHECK(link >= 0 && !getsockname(server, &out.sa, &len) && out.v4.sin_port == htons(port + 1));
	close(link);
	if (tcp)
		CHECK(!listen(server, 2));
	a = local(family, port + 2);
	char c;
	if (!tcp) {
		link = rewrite(send_hook, port, 8);
		CHECK(link >= 0 && sendto(client, "u", 1, 0, &a.sa, len) == 1);
		close(link);
		link = rewrite(recv_hook, port + 3, 9);
		CHECK(link >= 0 && recvfrom(server, &c, 1, MSG_DONTWAIT, &out.sa, &len) == 1);
		CHECK(c == 'u' && out.v4.sin_port == htons(port + 3));
		close(link);
	}
	link = rewrite(conn, port, 6);
	CHECK(link >= 0 && !connect(client, &a.sa, len));
	close(link);
	CHECK(!getpeername(client, &out.sa, &len) && out.v4.sin_port == htons(port));
	link = rewrite(peer, port + 4, 7);
	CHECK(link >= 0 && !getpeername(client, &out.sa, &len) && out.v4.sin_port == htons(port + 4));
	close(link);
	int dest = tcp ? accept(server, &out.sa, &len) : server;
	CHECK(dest >= 0 && send(client, "x", 1, 0) == 1);
	CHECK(recv(dest, &c, 1, MSG_DONTWAIT) == 1 && c == 'x');
	if (tcp)
		close(dest);
	close(client);
	close(server);
	for (int i = 0; i < (tcp ? 8 : 10); i++) {
		int n = value(hits, i);
		if (n < 1)
			printf("missing cgroup event %d\n", i);
		CHECK(n >= 1);
	}
	close(release);
	printf("B06 IPv%d %s lifecycle, denied bind, address and port rewrites OK\n",
	       six ? 6 : 4, tcp ? "TCP" : "UDP");
	return 0;
}

static int reset_hits(void)
{
	int zero = 0;
	for (int i = 0; i < 16; i++)
		CHECK(!elem(BPF_MAP_UPDATE_ELEM, hits, i, &zero));
	return 0;
}

static int traffic(void)
{
	CHECK(!reset_hits());
	int type = BPF_PROG_TYPE_CGROUP_SKB;
	int in = counted(type, BPF_CGROUP_INET_INGRESS, 0, 1);
	int out = counted(type, BPF_CGROUP_INET_EGRESS, 1, 1);
	CHECK(in >= 0 && out >= 0);
	for (int round = 0; round < 4; round++) {
		if (!round)
			CHECK(!write_text(CG "/cgroup.procs", "0"));
		if (round == 1)
			CHECK(!write_text(CHILD "/cgroup.procs", "0"));
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		union address a = local(AF_INET, 32101);
		CHECK(fd >= 0 && !bind(fd, &a.sa, sizeof(a.v4)));
		int drop = -1;
		if (round >= 2)
			drop = counted(type, round == 2 ? BPF_CGROUP_INET_INGRESS : BPF_CGROUP_INET_EGRESS, 2, 0);
		ssize_t sent = sendto(fd, "d", 1, 0, &a.sa, sizeof(a.v4));
		CHECK(round == 3 ? sent == -1 && errno == EPERM : sent == 1);
		char c;
		int got = recv(fd, &c, 1, MSG_DONTWAIT);
		CHECK(round < 2 ? got == 1 && c == 'd' : got < 0 && errno == EAGAIN);
		CHECK(value(hits, 0) == (round > 2 ? 2 : round) && value(hits, 1) == round);
		if (round >= 2) {
			CHECK(drop >= 0 && value(hits, 2) == round - 1);
			close(drop);
		}
		close(fd);
	}
	close(in);
	close(out);
	const struct bpf_insn f[] = {
		LD(6,1,offsetof(struct bpf_sock_ops, op)),
		JEQ(6,BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB,2),
		JEQ(6,BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB,11),
		INSN(BPF_JMP | BPF_JA,0,0,19,0),
		HIT(hits,3), INSN(BPF_JMP | BPF_JA,0,0,9,0), HIT(hits,4),
		MOV(0,1), EXIT_INSN,
	};
	int prog = program(BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS, f, COUNT(f));
	CHECK(prog >= 0);
	int link = attach_link(group, BPF_CGROUP_SOCK_OPS, prog);
	union address a = local(AF_INET, 32102);
	int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(link >= 0 && server >= 0 && client >= 0 && !bind(server, &a.sa, sizeof(a.v4)));
	CHECK(!listen(server, 2) && !connect(client, &a.sa, sizeof(a.v4)));
	int peer = accept(server, NULL, NULL);
	CHECK(peer >= 0 && value(hits, 3) == 1 && value(hits, 4) == 1);
	close(peer);
	close(client);
	close(server);
	close(link);
	puts("B07 ingress, egress, unrelated cgroup and active/passive TCP callbacks OK");
	return 0;
}

static int change_opt(int hook, int val)
{
	const struct bpf_insn f[] = {
		INSN(BPF_LDX | BPF_MEM | BPF_DW,2,1,offsetof(struct bpf_sockopt, optval),0),
		INSN(BPF_LDX | BPF_MEM | BPF_DW,3,1,offsetof(struct bpf_sockopt, optval_end),0),
		REG(4,2), ADD(4,4), MOV(0,0),
		LD(5,1,offsetof(struct bpf_sockopt, optlen)), INSN(BPF_JMP | BPF_JLT | BPF_K,5,0,3,4),
		INSN(BPF_JMP | BPF_JGT | BPF_X,4,3,2,0),
		INSN(BPF_ST | BPF_MEM | BPF_B,2,0,0,val), MOV(0,1), EXIT_INSN,
	};
	int prog = program(BPF_PROG_TYPE_CGROUP_SOCKOPT, hook, f, COUNT(f));
	CHECK(prog >= 0);
	return attach_link(group, hook, prog);
}

#define SYSCTL "/proc/sys/net/ipv4/ip_default_ttl"
static int options(void)
{
	int type = BPF_PROG_TYPE_CGROUP_SOCKOPT;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	int opt = 0;
	socklen_t len = sizeof(opt);
	int link = change_opt(BPF_CGROUP_SETSOCKOPT, 1);
	CHECK(fd >= 0 && link >= 0);
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, len));
	CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, 1) == -1 && errno == EPERM);
	close(link);
	CHECK(!getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, &len) && len == 4 && opt == 1);
	link = change_opt(BPF_CGROUP_GETSOCKOPT, 42);
	CHECK(link >= 0 && !getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, &len) && len == 4 && opt == 42);
	len = 1;
	CHECK(getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, &len) == -1 && errno == EPERM);
	close(link);
	len = sizeof(opt);
	link = counted(type, BPF_CGROUP_GETSOCKOPT, 5, 0);
	CHECK(link >= 0 && getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, &len) == -1 && errno == EPERM);
	close(link);
	link = counted(type, BPF_CGROUP_SETSOCKOPT, 6, 0);
	CHECK(link >= 0 && setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, len) == -1 && errno == EPERM);
	close(link);
	close(fd);
	char original[16] = {}, buf[16] = {};
	fd = open(SYSCTL, O_RDONLY);
	CHECK(fd >= 0 && read(fd, original, sizeof(original) - 1) > 0);
	close(fd);
	link = counted(BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL, 7, 0);
	fd = open(SYSCTL, O_RDWR);
	CHECK(link >= 0 && fd >= 0 && read(fd, buf, sizeof(buf)) == -1 && errno == EPERM);
	CHECK(write(fd, "42", 2) == -1 && errno == EPERM);
	close(fd);
	close(link);
	CHECK(value(hits, 5) == 1 && value(hits, 6) == 1 && value(hits, 7) == 2);
	CHECK(!write_text(SYSCTL, "43"));
	fd = open(SYSCTL, O_RDONLY);
	CHECK(fd >= 0 && read(fd, buf, sizeof(buf)) == 3 && !strcmp(buf, "43\n"));
	close(fd);
	CHECK(!write_text(SYSCTL, original));
	puts("B08 set/get sockopt rewrite, short lengths, deny and restored sysctl OK");
	return 0;
}

static int cgroups(void)
{
	CHECK(!mkdir(CG, 0700) && !mount("none", CG, "cgroup2", 0, NULL));
	CHECK(!mkdir(PARENT, 0700) && !mkdir(CHILD, 0700));
	int parent = open(PARENT, O_RDONLY | O_DIRECTORY);
	group = open(CHILD, O_RDONLY | O_DIRECTORY);
	hits = create(BPF_MAP_TYPE_ARRAY, 4, 16);
	CHECK(parent >= 0 && group >= 0 && hits >= 0);
	CHECK(!mknod("/tmp/zero", S_IFCHR | 0600, 0x105));
	CHECK(!write_text(CHILD "/cgroup.procs", "0"));
	CHECK(!devices(parent));
	CHECK(!addresses(AF_INET, SOCK_DGRAM) && !addresses(AF_INET, SOCK_STREAM));
	CHECK(!addresses(AF_INET6, SOCK_DGRAM) && !addresses(AF_INET6, SOCK_STREAM));
	CHECK(!traffic() && !options());
	CHECK(!write_text(CG "/cgroup.procs", "0"));
	close(group);
	close(parent);
	close(hits);
	CHECK(!rmdir(CHILD) && !rmdir(PARENT) && !umount(CG));
	return 0;
}

static int deliver(int type, int port, int server)
{
	int client = socket(AF_INET, type, 0);
	union address a = local(AF_INET, port);
	CHECK(client >= 0 && !connect(client, &a.sa, sizeof(a.v4)));
	CHECK(send(client, "m", 1, 0) == 1);
	struct pollfd p = { .fd = server, .events = POLLIN };
	CHECK(poll(&p, 1, 300) == 1);
	int fd = type == SOCK_STREAM ? accept(server, NULL, NULL) : server;
	char c;
	CHECK(fd >= 0 && recv(fd, &c, 1, MSG_DONTWAIT) == 1 && c == 'm');
	if (fd != server)
		close(fd);
	close(client);
	return 0;
}

static int select_socket(int type, int lookup)
{
	int port = 32300 + type * 2 + lookup, one = 1, server[2];
	union address a = local(AF_INET, port);
	for (int i = 0; i < 2; i++) {
		server[i] = socket(AF_INET, type, 0);
		CHECK(server[i] >= 0 && !setsockopt(server[i], SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)));
		CHECK(!bind(server[i], &a.sa, sizeof(a.v4)));
		if (type == SOCK_STREAM)
			CHECK(!listen(server[i], 2));
	}
	int m = create(lookup ? BPF_MAP_TYPE_SOCKMAP : BPF_MAP_TYPE_REUSEPORT_SOCKARRAY, 8, 1);
	CHECK(m >= 0 && !reset_hits());
	int link = -1;
	if (lookup) {
		const struct bpf_insn f[] = {
			LD(2,1,offsetof(struct bpf_sk_lookup, local_port)),
			JEQ(2,port,2), MOV(0,SK_PASS), EXIT_INSN,
			REG(6,1), HIT(hits,0), LOOKUP(m,0), JEQ(0,0,7),
			REG(7,0), REG(1,6), REG(2,7), MOV(3,BPF_SK_LOOKUP_F_NO_REUSEPORT),
			CALL(sk_assign), REG(1,7), CALL(sk_release), MOV(0,SK_PASS), EXIT_INSN,
		};
		int prog = program(BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP, f, COUNT(f));
		int ns = open("/proc/self/ns/net", O_RDONLY);
		CHECK(ns >= 0 && prog >= 0);
		link = attach_link(ns, BPF_SK_LOOKUP, prog);
		CHECK(link >= 0);
		close(ns);
		int status;
		pid_t child = fork();
		CHECK(child >= 0);
		if (!child) {
			if (unshare(CLONE_NEWNET) || loopback())
				_exit(1);
			int other = socket(AF_INET, type, 0);
			_exit(other < 0 || bind(other, &a.sa, sizeof(a.v4)) ||
			      (type == SOCK_STREAM && listen(other, 1)) || deliver(type, port, other));
		}
		CHECK(waitpid(child, &status, 0) == child && !status && !value(hits, 0));
	} else {
		const struct bpf_insn f[] = {
			REG(6,1), HIT(hits,0), ST(10,-4,0), REG(1,6), MAP(2,m),
			REG(3,10), ADD(3,-4), MOV(4,0), CALL(sk_select_reuseport),
			MOV(0,SK_PASS), EXIT_INSN,
		};
		int prog = program(BPF_PROG_TYPE_SK_REUSEPORT, BPF_SK_REUSEPORT_SELECT, f, COUNT(f));
		CHECK(prog >= 0 && !setsockopt(server[0], SOL_SOCKET, SO_ATTACH_REUSEPORT_EBPF, &prog, sizeof(prog)));
		close(prog);
	}
	for (int i = 0; i < 2; i++) {
		uint64_t target = server[i], cookie;
		CHECK(!elem(BPF_MAP_UPDATE_ELEM, m, 0, &target));
		CHECK(!elem(BPF_MAP_LOOKUP_ELEM, m, 0, &cookie) && cookie);
		CHECK(!deliver(type, port, server[i]));
		struct pollfd p = { .fd = server[!i], .events = POLLIN };
		CHECK(!poll(&p, 1, 0));
	}
	CHECK(value(hits, 0) >= 2);
	CHECK(!close(server[1]));
	/* A pending reference can outlive close, especially with a proxy.
	 * Require removal from the socket map before testing fallback. */
	for (int retry = 0; ; retry++) {
		uint64_t cookie;
		if (elem(BPF_MAP_LOOKUP_ELEM, m, 0, &cookie) < 0) {
			CHECK(errno == ENOENT);
			break;
		}
		CHECK(retry < 500);
		usleep(1000);
	}
	int before = value(hits, 0);
	CHECK(!deliver(type, port, server[0]));
	if (lookup) {
		CHECK(value(hits, 0) > before);
		close(link);
	} else
		CHECK(!setsockopt(server[0], SOL_SOCKET, SO_DETACH_REUSEPORT_BPF, &one, sizeof(one)));
	before = value(hits, 0);
	CHECK(!deliver(type, port, server[0]) && value(hits, 0) == before);
	close(server[0]);
	close(m);
	printf("B09 %s %s selected socket, close, fallback and detach OK\n",
	       type == SOCK_STREAM ? "TCP" : "UDP", lookup ? "lookup" : "reuseport");
	return 0;
}

static int nf_attach(int prog, int family, int hook, int priority)
{
	union bpf_attr a = { .link_create = {
		.prog_fd = prog, .attach_type = BPF_NETFILTER,
		.netfilter = { .pf = family, .hooknum = hook, .priority = priority },
	} };
	return bpf(BPF_LINK_CREATE, &a);
}

static int nf_program(int key, int verdict)
{
	const struct bpf_insn f[] = { HIT(hits,key), MOV(0,verdict), EXIT_INSN };
	return program(BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER, f, COUNT(f));
}

/* Inject an Ethernet frame into the router from another IPv4/IPv6 prefix. */
static int forward_packet(int family, int tx, int input)
{
	int six = family == AF_INET6;
	struct request q = link_request(RTM_GETLINK, input), reply;
	CHECK(!netlink(&q, &reply));
	int n = IFLA_PAYLOAD(&reply.hdr);
	struct rtattr *a;
	unsigned char frame[64] = { [6] = 2, [11] = 3 };
	for (a = IFLA_RTA(&reply.link); RTA_OK(a, n); a = RTA_NEXT(a, n))
		if (a->rta_type == IFLA_ADDRESS)
			memcpy(frame, RTA_DATA(a), 6);
	unsigned char *ip = frame + 14;
	if (six) {
		frame[12] = 0x86; frame[13] = 0xdd;
		ip[0] = 0x60; ip[5] = 10; ip[6] = 59; ip[7] = 64;
		CHECK(inet_pton(AF_INET6, "fd11::2", ip + 8) == 1);
		CHECK(inet_pton(AF_INET6, "fd12::3", ip + 24) == 1);
	} else {
		frame[12] = 8;
		ip[0] = 0x45; ip[3] = 50; ip[8] = 64; ip[9] = 253;
		CHECK(inet_pton(AF_INET, "10.21.0.2", ip + 12) == 1);
		CHECK(inet_pton(AF_INET, "10.22.0.3", ip + 16) == 1);
		unsigned sum = 0;
		for (int i = 0; i < 20; i += 2)
			sum += ip[i] * 256 + ip[i + 1];
		sum = (sum & 65535) + (sum >> 16);
		ip[10] = ~sum >> 8; ip[11] = ~sum;
	}
	struct sockaddr_ll ll = { .sll_family = AF_PACKET, .sll_ifindex = tx };
	int fd = socket(AF_PACKET, SOCK_RAW, 0);
	CHECK(fd >= 0 && sendto(fd, frame, sizeof(frame), 0, (void *)&ll, sizeof(ll)) == sizeof(frame));
	return close(fd);
}

static int add_address(int family, int input, int output)
{
	int six = family == AF_INET6;
	unsigned char address[16];
	CHECK(inet_pton(family, six ? (output ? "fd12::1" : "fd11::1") : (output ? "10.22.0.1" : "10.21.0.1"), address) == 1);
	struct request q = {
		.hdr = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg)), .nlmsg_type = RTM_NEWADDR,
			 .nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL },
		.addr = { .ifa_index = input, .ifa_family = family, .ifa_prefixlen = six ? 64 : 24,
			  .ifa_flags = IFA_F_NODAD },
	};
	add(&q, IFA_LOCAL, address, six ? 16 : 4);
	add(&q, IFA_ADDRESS, address, six ? 16 : 4);
	return netlink(&q, NULL);
}

/* A veth can report carrier before linkwatch activates its TX queue.
 * Confirm actual L2 delivery before sending the single measured IP frame.
 */
static int ready_pair(int tx, int input)
{
	unsigned char frame[64] = { [0] = 2, [6] = 2, [11] = 3, [12] = 0x88, [13] = 0xba };
	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_ifindex = input, .sll_protocol = htons(0x88ba) };
	int fd = socket(AF_PACKET, SOCK_RAW, addr.sll_protocol);
	CHECK(fd >= 0 && !bind(fd, (void *)&addr, sizeof(addr)));
	addr.sll_ifindex = tx;
	struct pollfd p = { .fd = fd, .events = POLLIN };
	for (int i = 0; i < 100; i++) {
		int n = sendto(fd, frame, sizeof(frame), 0, (void *)&addr, sizeof(addr));
		CHECK(n == sizeof(frame) || (n == -1 && errno == ENOBUFS));
		if (poll(&p, 1, 20) == 1)
			return close(fd);
	}
	close(fd);
	return -1;
}

static int forwarding(int family, int input)
{
	int output, peer;
	int six = family == AF_INET6;
	CHECK(!named_pair(&output, &peer, "out0", "out1"));
	CHECK(!add_address(family, input, 0) && !add_address(family, output, 1));
	union address dest = local(family, 1);
	CHECK(inet_pton(family, six ? "fd12::3" : "10.22.0.3",
			six ? (void *)&dest.v6.sin6_addr : (void *)&dest.v4.sin_addr) == 1);
	/* IPv6 prefix routes may not be usable until the carrier update. */
	int fd = socket(family, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	for (int i = 0; i < 500; i++) {
		if (!connect(fd, &dest.sa, six ? sizeof(dest.v6) : sizeof(dest.v4)))
			break;
		CHECK(i != 499);
		usleep(1000);
	}
	close(fd);
	return write_text(six ? "/proc/sys/net/ipv6/conf/all/forwarding" : "/proc/sys/net/ipv4/ip_forward", "1");
}

static int netfilter(int family)
{
	int tx = -1, input = -1;
	int first = nf_program(0, NF_ACCEPT), drop = nf_program(1, NF_DROP), last = nf_program(2, NF_ACCEPT);
	CHECK(first >= 0 && drop >= 0 && last >= 0);
	CHECK(nf_attach(first, AF_UNIX, NF_INET_LOCAL_IN, 0) == -1 && errno == EAFNOSUPPORT);
	CHECK(nf_attach(first, family, NF_INET_LOCAL_IN, INT32_MAX) == -1 && errno == ERANGE);
	CHECK(nf_attach(first, family, NF_INET_LOCAL_IN, INT32_MIN) == -1 && errno == ERANGE);
	int fd = socket(family, SOCK_DGRAM, 0);
	union address addr = local(family, 32400);
	int len = family == AF_INET6 ? sizeof(addr.v6) : sizeof(addr.v4);
	CHECK(fd >= 0 && !bind(fd, &addr.sa, len));
	int hooks[] = { NF_INET_LOCAL_IN, NF_INET_LOCAL_OUT, NF_INET_FORWARD };
	for (unsigned i = 0; i < COUNT(hooks); i++) {
		int hook = hooks[i];
		if (hook == NF_INET_FORWARD)
			CHECK(!pair_create(&tx, &input) && !ready_pair(tx, input) && !forwarding(family, input));
		CHECK(!reset_hits());
		int late = nf_attach(last, family, hook, 25);
		int early = nf_attach(first, family, hook, -25);
		int gate = nf_attach(drop, family, hook, 0);
		CHECK(early >= 0 && late >= 0 && gate >= 0);
		union bpf_attr u = { .link_update = { .link_fd = gate, .new_prog_fd = first } };
		CHECK(bpf(BPF_LINK_UPDATE, &u) == -1 && errno == EOPNOTSUPP);
		for (int pass = 0; pass < 2; pass++) {
			if (pass) {
				union bpf_attr d = { .link_detach.link_fd = gate };
				CHECK(!bpf(BPF_LINK_DETACH, &d));
				close(gate);
			}
			if (hook == NF_INET_FORWARD) {
				CHECK(!forward_packet(family, tx, input));
			} else {
				char c;
				int sent = sendto(fd, "n", 1, 0, &addr.sa, len);
				CHECK(!pass && hook == NF_INET_LOCAL_OUT ? sent == -1 && errno == EPERM : sent == 1);
				int got = recv(fd, &c, 1, MSG_DONTWAIT);
				CHECK(pass ? got == 1 && c == 'n' : got < 0 && errno == EAGAIN);
			}
			for (int retry = 0; retry < 2000 && value(hits, pass ? 2 : 1) == 0; retry++)
				usleep(1000);
			int a = value(hits, 0), b = value(hits, 1), c = value(hits, 2);
			printf("B10 family=%d hook=%d pass=%d counters=%d/%d/%d\n", family, hook, pass, a, b, c);
			CHECK(a == 1 + pass && b == 1 && c == pass);
		}
		close(early);
		close(late);
	}
	close(fd);
	close(first);
	close(drop);
	close(last);
	return 0;
}

static void finish_attr(struct request *q, struct rtattr *attr)
{
	attr->rta_len = (char *)q + q->hdr.nlmsg_len - (char *)attr;
}

static int clsact(int idx, int enable)
{
	struct request q = {
		.hdr = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)),
			 .nlmsg_type = enable ? RTM_NEWQDISC : RTM_DELQDISC,
			 .nlmsg_flags = enable ? NLM_F_CREATE | NLM_F_EXCL : 0 },
		.tc = { .tcm_ifindex = idx, .tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0),
			.tcm_parent = TC_H_CLSACT },
	};
	add(&q, TCA_KIND, "clsact", 7);
	return netlink(&q, NULL);
}

static int classifier(int idx, int ingress, int action, int prog)
{
	struct request q = {
		.hdr = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)), .nlmsg_type = RTM_NEWTFILTER,
			 .nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL },
		.tc = { .tcm_ifindex = idx, .tcm_info = 1 << 16 | htons(ETH_P_ALL),
			.tcm_parent = TC_H_MAKE(TC_H_CLSACT, ingress ? TC_H_MIN_INGRESS : TC_H_MIN_EGRESS) },
	};
	add(&q, TCA_KIND, action ? "matchall" : "bpf", action ? 9 : 4);
	struct rtattr *opts = add(&q, TCA_OPTIONS, NULL, 0);
	if (action) {
		struct rtattr *acts = add(&q, TCA_MATCHALL_ACT, NULL, 0);
		struct rtattr *item = add(&q, 1, NULL, 0);
		add(&q, TCA_ACT_KIND, "bpf", 4);
		struct rtattr *p = add(&q, TCA_ACT_OPTIONS, NULL, 0);
		struct tc_act_bpf act = { .action = TC_ACT_OK };
		add(&q, TCA_ACT_BPF_PARMS, &act, sizeof(act));
		add(&q, TCA_ACT_BPF_FD, &prog, sizeof(prog));
		finish_attr(&q, p);
		finish_attr(&q, item);
		finish_attr(&q, acts);
	} else {
		int flags = TCA_BPF_FLAG_ACT_DIRECT;
		add(&q, TCA_BPF_FD, &prog, sizeof(prog));
		add(&q, TCA_BPF_NAME, "test", 5);
		add(&q, TCA_BPF_FLAGS, &flags, sizeof(flags));
	}
	finish_attr(&q, opts);
	return netlink(&q, NULL);
}

static int tc_listener(int idx)
{
	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_protocol = htons(0x88b6),
				    .sll_ifindex = idx };
	int fd = socket(AF_PACKET, SOCK_RAW, addr.sll_protocol);
	CHECK(fd >= 0 && !bind(fd, (void *)&addr, sizeof(addr)));
	return fd;
}

static int tc_send(int tx, int dst, int alt, int want)
{
	unsigned char frame[64] = { [0] = 2, [6] = 2, [11] = 3, [12] = 0x88, [13] = 0xb6, [14] = 0x5a };
	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_ifindex = tx, .sll_protocol = htons(0x88b6) };
	int fd = socket(AF_PACKET, SOCK_RAW, 0);
	CHECK(fd >= 0);
	int n = sendto(fd, frame, sizeof(frame), 0, (void *)&addr, sizeof(addr));
	CHECK(n == 64 || (want < 0 && n == -1 && errno == ENOBUFS));
	close(fd);
	struct pollfd pf[] = { { .fd = dst, .events = POLLIN }, { .fd = alt, .events = POLLIN } };
	CHECK(poll(pf, 2, want < 0 ? 10 : 300) == (want >= 0));
	if (want >= 0) {
		CHECK(pf[want].revents & POLLIN);
		CHECK(recv(pf[want].fd, frame, sizeof(frame), MSG_DONTWAIT) == 64 && frame[14] == 0x5a);
	}
	return 0;
}

static int tc_program(int type, int hook, int mark, int result, int redirect)
{
	const struct bpf_insn f[] = {
		LD(2,1,offsetof(struct __sk_buff, protocol)), JEQ(2,htons(0x88b6),2),
		MOV(0,TC_ACT_UNSPEC), EXIT_INSN,
		ST(1,offsetof(struct __sk_buff, mark),mark),
		LD(6,1,offsetof(struct __sk_buff, mark)), HIT(hits,0),
		LOOKUP(hits,1), JEQ(0,0,1), STX(0,6,0),
	};
	const struct bpf_insn verdict[] = { MOV(0,result), EXIT_INSN };
	const struct bpf_insn forward[] = { MOV(1,redirect), MOV(2,0), CALL(redirect), EXIT_INSN };
	struct bpf_insn insns[COUNT(f) + COUNT(forward)];
	size_t len = redirect ? sizeof(forward) : sizeof(verdict);
	memcpy(insns, f, sizeof(f));
	memcpy(insns + COUNT(f), redirect ? forward : verdict, len);
	return program(type, hook, insns, COUNT(f) + len / sizeof(*f));
}

static int tc_order(int tx, int dst, int alt, int idx, int hook)
{
	int type = BPF_PROG_TYPE_SCHED_CLS;
	int first = tc_program(type, hook, 11, TCX_NEXT, 0);
	int second = tc_program(type, hook, 22, TCX_PASS, 0);
	int replacement = tc_program(type, hook, 33, TCX_DROP, 0);
	CHECK(first >= 0 && second >= 0 && replacement >= 0);
	union bpf_attr a = { .link_create = {
		.target_ifindex = idx, .attach_type = hook, .prog_fd = second,
	} };
	int tail = bpf(BPF_LINK_CREATE, &a);
	CHECK(tail >= 0);
	a.link_create.prog_fd = first;
	a.link_create.flags = BPF_F_BEFORE;
	int head = bpf(BPF_LINK_CREATE, &a);
	CHECK(head >= 0);
	uint32_t ids[2] = {}, links[2] = {}, pf[2] = {}, lf[2] = {};
	union bpf_attr query = { .query = {
		.target_ifindex = idx, .attach_type = hook, .count = 1,
		.prog_ids = (uintptr_t)ids, .link_ids = (uintptr_t)links,
		.prog_attach_flags = (uintptr_t)pf, .link_attach_flags = (uintptr_t)lf,
	} };
	CHECK(bpf(BPF_PROG_QUERY, &query) == -1 && errno == ENOSPC && query.query.count == 2);
	CHECK(ids[0] && !ids[1] && !bpf(BPF_PROG_QUERY, &query));
	union bpf_attr bad = query;
	bad.query.prog_ids = 1;
	CHECK(bpf(BPF_PROG_QUERY, &bad) == -1 && errno == EFAULT);
	CHECK(ids[1] && links[0] && links[1] && query.query.revision > 1 && !lf[0] && !pf[1]);
	union bpf_attr get = { .link_id = links[0] };
	int ref = bpf(BPF_LINK_GET_FD_BY_ID, &get);
	CHECK(ref >= 0 && !close(ref));
	CHECK(!reset_hits() && !tc_send(tx, dst, alt, 0));
	CHECK(value(hits, 0) == 2 && value(hits, 1) == 22);
	union bpf_attr update = { .link_update = {
		.link_fd = head, .new_prog_fd = replacement, .flags = BPF_F_REPLACE, .old_prog_fd = second,
	} };
	CHECK(bpf(BPF_LINK_UPDATE, &update) == -1 && errno == EPERM);
	update.link_update.old_prog_fd = first;
	CHECK(!bpf(BPF_LINK_UPDATE, &update) && !tc_send(tx, dst, alt, -1));
	CHECK(value(hits, 0) == 3 && value(hits, 1) == 33);
	close(head);
	CHECK(!tc_send(tx, dst, alt, 0) && value(hits, 0) == 4 && value(hits, 1) == 22);
	close(tail);
	CHECK(!bpf(BPF_PROG_QUERY, &query) && !query.query.count);
	close(first);
	close(second);
	close(replacement);
	return 0;
}

static int tc_checks(int tx, int input)
{
	int redirect, receiver;
	CHECK(!named_pair(&redirect, &receiver, "yr0", "yr1"));
	CHECK(!ready_pair(tx, input) && !ready_pair(redirect, receiver));
	int dst = tc_listener(input), alt = tc_listener(receiver);
	CHECK(dst >= 0 && alt >= 0);
	for (int in = 0; in <= 1; in++) {
		int idx = in ? input : tx;
		int hook = in ? BPF_TCX_INGRESS : BPF_TCX_EGRESS;
		for (int kind = 0; kind < 3; kind++) {
			int type = kind == 1 ? BPF_PROG_TYPE_SCHED_ACT : BPF_PROG_TYPE_SCHED_CLS;
			for (int mode = 0; mode < 3; mode++) {
				int mark = 100 + kind * 3 + mode;
				int fd = tc_program(type, kind == 2 ? hook : 0, mark,
						    mode == 1 ? TC_ACT_SHOT : TC_ACT_OK, mode == 2 ? redirect : 0);
				CHECK(fd >= 0 && !reset_hits());
				int link = -1;
				if (kind == 2) {
					link = attach_link(idx, hook, fd);
					CHECK(link >= 0);
				} else {
					CHECK(!clsact(idx, 1));
					CHECK(classifier(idx, in, kind, -1) < 0);
					CHECK(!classifier(idx, in, kind, fd));
					close(fd);
				}
				CHECK(!tc_send(tx, dst, alt, mode == 2 ? 1 : -mode));
				CHECK(value(hits, 0) == 1 && value(hits, 1) == mark);
				if (kind == 2)
					close(link);
				else
					CHECK(!clsact(idx, 0));
				CHECK(!tc_send(tx, dst, alt, 0) && value(hits, 0) == 1);
			}
		}
		CHECK(!tc_order(tx, dst, alt, idx, hook));
		printf("B04 %s cls_bpf, act_bpf, TCX mark/drop/redirect/order/replace OK\n",
		       in ? "ingress" : "egress");
	}
	close(dst);
	close(alt);
	return 0;
}

static int rejected(void)
{
	/* These configurations have neither BPF_EVENTS nor kernel BTF. */
	const struct bpf_insn f[] = { MOV(0,0), EXIT_INSN };
	const int types[] = { BPF_PROG_TYPE_KPROBE, BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_PERF_EVENT,
			      BPF_PROG_TYPE_TRACING, BPF_PROG_TYPE_LSM, BPF_PROG_TYPE_STRUCT_OPS, BPF_PROG_TYPE_EXT };
	for (unsigned i = 0; i < COUNT(types); i++) {
		union bpf_attr a = {
			.prog_type = types[i], .insns = (uintptr_t)f, .insn_cnt = COUNT(f),
			.license = (uintptr_t)"GPL",
		};
		CHECK(bpf(BPF_PROG_LOAD, &a) == -1);
		printf("BPF unsupported type=%d errno=%d\n", types[i], errno);
	}
	return 0;
}

static int bridge(void)
{
	int tx, left, right, rx;
	CHECK(!named_pair(&tx, &left, "bl0", "bl1") && !named_pair(&right, &rx, "br0", "br1"));
	struct request q = link_request(RTM_NEWLINK, 0);
	q.hdr.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
	add(&q, IFLA_IFNAME, "brtest", 7);
	struct rtattr *info = add(&q, IFLA_LINKINFO, NULL, 0);
	add(&q, IFLA_INFO_KIND, "bridge", 7);
	finish_attr(&q, info);
	CHECK(!netlink(&q, NULL));
	int br = if_nametoindex("brtest");
	CHECK(br > 0 && !up(br, 1));
	int ports[] = { left, right };
	for (int i = 0; i < 2; i++) {
		q = link_request(RTM_SETLINK, ports[i]);
		add(&q, IFLA_MASTER, &br, sizeof(br));
		CHECK(!netlink(&q, NULL));
	}
	const struct bpf_insn f[] = {
		LD(2,1,offsetof(struct __sk_buff, protocol)), JEQ(2,htons(0x88b6),2),
		MOV(0,TCX_NEXT), EXIT_INSN, LD(6,1,offsetof(struct __sk_buff, ingress_ifindex)),
		HIT(hits,0), LOOKUP(hits,1), JEQ(0,0,1), STX(0,6,0), MOV(0,TCX_PASS), EXIT_INSN,
	};
	CHECK(!reset_hits());
	int prog = program(BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS, f, COUNT(f));
	CHECK(!ready_pair(tx, rx));
	int link = attach_link(left, BPF_TCX_INGRESS, prog);
	int dst = tc_listener(rx);
	CHECK(link >= 0 && dst >= 0 && !tc_send(tx, dst, -1, 0));
	CHECK(value(hits, 0) == 1 && value(hits, 1) == left);
	CHECK(!tc_send(tx, dst, -1, 0) && value(hits, 0) == 2);
	close(link);
	close(dst);
	puts("BPF bridge ingress ifindex and single hit OK");
	return 0;
}

static int isolated(void)
{
	CHECK(!unshare(CLONE_NEWNET) && !loopback());
	hits = create(BPF_MAP_TYPE_ARRAY, 4, 16);
	CHECK(hits >= 0);
	for (int i = 0; i < 2; i++) {
		CHECK(!select_socket(SOCK_DGRAM, i));
		CHECK(!select_socket(SOCK_STREAM, i));
	}
	int tx, input;
	CHECK(!pair_create(&tx, &input));
	CHECK(!tc_checks(tx, input) && !bridge());
	/* br_netfilter also submits bridged multicast frames to FORWARD.
	 * Give each routing test an independent namespace without a bridge.
	 */
	int previous[2];
	for (int six = 0; six <= 1; six++) {
		/* Keep asynchronous veth and bridge teardown outside the measurement. */
		previous[six] = open("/proc/self/ns/net", O_RDONLY);
		CHECK(previous[six] >= 0 && !unshare(CLONE_NEWNET) && !loopback());
		CHECK(!netfilter(six ? AF_INET6 : AF_INET));
	}
	close(previous[0]);
	close(previous[1]);
	close(hits);
	return 0;
}

/* Run in a VM with --syscall-netns=worknet. Host descriptors never
 * cross into the guest BPF descriptor table. */
int kwdirect_checks(int jit)
{
	use_jit = jit;
	if (jit)
		CHECK(!write_text("/proc/sys/net/core/bpf_jit_enable", "1"));
	CHECK(!loopback());
	int initial = open("/proc/self/ns/net", O_RDONLY);
	int host = open("/run/netns/worknet", O_RDONLY);
	CHECK(initial >= 0 && host >= 0);
	CHECK(!mkdir(CG, 0700) && !mount("none", CG, "cgroup2", 0, NULL));
	group = open(CG, O_RDONLY | O_DIRECTORY);
	hits = create(BPF_MAP_TYPE_ARRAY, 4, 16);
	CHECK(group >= 0 && hits >= 0);
	const int types[] = {
		BPF_PROG_TYPE_CGROUP_SOCK, BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
		BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
		BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_PROG_TYPE_CGROUP_SOCKOPT,
		BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_PROG_TYPE_CGROUP_SKB,
		BPF_PROG_TYPE_CGROUP_SKB, BPF_PROG_TYPE_CGROUP_SOCK,
	};
	const int hooks[] = {
		BPF_CGROUP_INET_SOCK_CREATE, BPF_CGROUP_INET4_BIND, BPF_CGROUP_INET4_CONNECT,
		BPF_CGROUP_UDP4_SENDMSG, BPF_CGROUP_UDP4_RECVMSG, BPF_CGROUP_SETSOCKOPT,
		BPF_CGROUP_GETSOCKOPT, BPF_CGROUP_INET_INGRESS, BPF_CGROUP_INET_EGRESS,
		BPF_CGROUP_INET_SOCK_RELEASE,
	};
	int links[COUNT(hooks)];
	for (unsigned i = 0; i < COUNT(hooks); i++) {
		links[i] = counted(types[i], hooks[i], i, 1);
		CHECK(links[i] >= 0);
	}
	int filter = constant(BPF_PROG_TYPE_SOCKET_FILTER, 0, 128);
	int reuse = constant(BPF_PROG_TYPE_SK_REUSEPORT, BPF_SK_REUSEPORT_SELECT, SK_PASS);
	CHECK(filter >= 0 && reuse >= 0);
	for (int direct = 0; direct <= 1; direct++) {
		if (direct)
			CHECK(!setns(host, CLONE_NEWNET));
		for (int tcp = 0; tcp <= 1; tcp++) {
			CHECK(!reset_hits());
			int type = tcp ? SOCK_STREAM : SOCK_DGRAM;
			int server = socket(AF_INET, type, 0), client = socket(AF_INET, type, 0);
			CHECK(server >= 0 && client >= 0);
			union address a = local(AF_INET, 0), peer;
			socklen_t len = sizeof(a.v4);
			int one = 1;
			CHECK(!setsockopt(server, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)));
			if (direct) {
				CHECK(setsockopt(server, SOL_SOCKET, SO_ATTACH_BPF, &filter, sizeof(filter)) == -1 &&
				      errno == ENOPROTOOPT);
				CHECK(setsockopt(server, SOL_SOCKET, SO_ATTACH_REUSEPORT_EBPF, &reuse, sizeof(reuse)) == -1 &&
				      errno == ENOPROTOOPT);
			}
			socklen_t size = sizeof(one);
			CHECK(!getsockopt(server, SOL_SOCKET, SO_REUSEPORT, &one, &size) && one == 1);
			CHECK(!bind(server, &a.sa, len) && !getsockname(server, &a.sa, &len));
			if (tcp)
				CHECK(!listen(server, 1));
			else
				CHECK(sendto(client, "u", 1, 0, &a.sa, len) == 1);
			CHECK(!connect(client, &a.sa, len));
			int dest = tcp ? accept(server, NULL, NULL) : server;
			CHECK(dest >= 0);
			if (tcp)
				CHECK(send(client, "t", 1, 0) == 1);
			char c;
			CHECK(recvfrom(dest, &c, 1, 0, &peer.sa, &len) == 1 && c == (tcp ? 't' : 'u'));
			if (tcp)
				close(dest);
			close(server);
			close(client);
			printf("BPF path=%s proto=%s hooks=", direct ? "kwsock" : "inet", tcp ? "tcp" : "udp");
			int counts[COUNT(hooks)];
			for (unsigned i = 0; i < COUNT(hooks); i++) {
				counts[i] = value(hits, i);
				printf("%s%d", i ? "/" : "", counts[i]);
			}
			puts("");
			for (unsigned i = 0; i < COUNT(hooks); i++) {
				int expected = direct ? i == 5 || i == 6 : !tcp || (i != 3 && i != 4);
				CHECK((counts[i] > 0) == expected);
			}
		}
	}
	CHECK(!setns(initial, CLONE_NEWNET));
	for (unsigned i = 0; i < COUNT(hooks); i++)
		close(links[i]);
	close(initial);
	close(host);
	close(filter);
	close(reuse);
	close(hits);
	close(group);
	CHECK(!umount(CG) && !rmdir(CG));
	puts("PASS BPF direct and guest paths");
	return 0;
}

int kwhooks_checks(int jit, int native)
{
	use_jit = jit;
	if (jit && !native)
		CHECK(!write_text("/proc/sys/net/core/bpf_jit_enable", "1"));
	if (native)
		CHECK(!mount("none", "/tmp", "tmpfs", 0, NULL));
	CHECK(!loopback());
	CHECK(!rejected() && !lifecycle());
	CHECK(!maps(native));
	CHECK(!filters(0) && !filters(1));
	CHECK(!cgroups());
	int status;
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(isolated() ? 1 : 0);
	CHECK(waitpid(child, &status, 0) == child && !status);
	return 0;
}
