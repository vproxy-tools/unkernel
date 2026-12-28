/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
#include <linux/netfilter.h>
#include "kwbpf.h"

#include "kwroute.h"

static int index0, control, rx, xdp_jit;

static int attach(int idx, int fd, unsigned flags, int old)
{
	struct request q = link_request(RTM_SETLINK, idx);
	struct rtattr *x = add(&q, IFLA_XDP | NLA_F_NESTED, NULL, 0);
	add(&q, IFLA_XDP_FD, &fd, sizeof(fd));
	add(&q, IFLA_XDP_FLAGS, &flags, sizeof(flags));
	if (flags & XDP_FLAGS_REPLACE)
		add(&q, IFLA_XDP_EXPECTED_FD, &old, sizeof(old));
	x->rta_len = (char *)&q + q.hdr.nlmsg_len - (char *)x;
	return netlink(&q, NULL);
}

static int attached(int idx, int mode, int fd)
{
	struct request q = link_request(RTM_GETLINK, idx), reply;
	CHECK(!netlink(&q, &reply));
	int n = IFLA_PAYLOAD(&reply.hdr);
	struct rtattr *a;
	for (a = IFLA_RTA(&reply.link); RTA_OK(a, n); a = RTA_NEXT(a, n)) {
		if ((a->rta_type & NLA_TYPE_MASK) != IFLA_XDP)
			continue;
		int len = RTA_PAYLOAD(a), actual = -1;
		uint32_t id = 0;
		struct rtattr *v;
		for (v = RTA_DATA(a); RTA_OK(v, len); v = RTA_NEXT(v, len)) {
			if (v->rta_type == IFLA_XDP_ATTACHED)
				actual = *(unsigned char *)RTA_DATA(v);
			if (v->rta_type == IFLA_XDP_PROG_ID)
				memcpy(&id, RTA_DATA(v), sizeof(id));
		}
		CHECK(actual == mode);
		struct bpf_prog_info info = {};
		union bpf_attr attr = { .info = {
			.bpf_fd = fd, .info_len = sizeof(info), .info = (uintptr_t)&info,
		} };
		if (fd >= 0)
			CHECK(!bpf(BPF_OBJ_GET_INFO_BY_FD, &attr) && info.id);
		CHECK(info.id == id);
		return 0;
	}
	return -1;
}

static int listener(int idx)
{
	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_protocol = htons(0x88b6),
				    .sll_ifindex = idx };
	int fd = socket(AF_PACKET, SOCK_RAW, addr.sll_protocol);
	CHECK(fd >= 0 && !bind(fd, (void *)&addr, sizeof(addr)));
	int bytes = 2 << 20;
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bytes, sizeof(bytes)));
	return fd;
}

static int transmit(int idx, unsigned char *frame, unsigned len)
{
	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_ifindex = idx,
				    .sll_protocol = htons(frame[12] * 256 + frame[13]) };
	CHECK(sendto(control, frame, len, 0, (void *)&addr, sizeof(addr)) == len);
	return 0;
}

static int inject(unsigned count, unsigned length, unsigned fault, unsigned tag)
{
	unsigned char frame[64] = {2,0,0,0,0,2, 2,0,0,0,0,1, 0x88,0xb5,
				   count, length >> 8, length, fault, tag};
	return transmit(index0, frame, sizeof(frame));
}

static int receive(int fd, int tag, int seq, int len)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	unsigned char data[8192];
	CHECK(poll(&p, 1, len ? 1000 : 15) == !!len);
	if (len) {
		CHECK(recv(fd, data, sizeof(data), MSG_DONTWAIT) == len);
		CHECK(data[18] == tag && data[20] == seq);
	}
	return 0;
}

static int action(int act)
{
	const struct bpf_insn prog[] = {
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, act), EXIT_INSN,
	};
	return load(BPF_PROG_TYPE_XDP, prog, COUNT(prog));
}

struct counts {
	uint64_t dequeued, short_frame, long_frame, nomem, mismatch, error, skb;
	uint64_t run, pass, drop, aborted, invalid, tx, tx_error, redirect, redirect_error;
	uint64_t flush, pass_error, accepted, sent, send_error, full, remote, cancelled, budget;
};

static int stats(struct counts *c)
{
	struct {
		uint32_t cmd, n;
		struct counts data;
	} buf = { .cmd = 0x1d, .n = sizeof(*c) / 8 }; /* ETHTOOL_GSTATS */
	struct ifreq ifr = { .ifr_name = "eth0" };
	ifr.ifr_data = (void *)&buf;
	CHECK(!ioctl(control, 0x8946, &ifr) && buf.n == sizeof(*c) / 8);
	*c = buf.data;
	return 0;
}

static int drained(uint64_t n)
{
	for (int i = 0; i < 500; i++) {
		struct counts c;
		CHECK(!stats(&c));
		if (c.dequeued == n)
			return 0;
		usleep(1000);
	}
	return -1;
}

#define DRV XDP_FLAGS_DRV_MODE

static int modes(int pass)
{
	struct counts before, after;
	int drop = action(XDP_DROP);
	CHECK(drop >= 0);
	CHECK(attach(index0, pass, XDP_FLAGS_HW_MODE, 0) < 0);
	CHECK(!attached(index0, XDP_ATTACHED_NONE, -1));
	CHECK(!attach(index0, pass, 0, 0));
	CHECK(!attached(index0, XDP_ATTACHED_DRV, pass));
	CHECK(attach(index0, drop, XDP_FLAGS_SKB_MODE, 0) < 0);
	CHECK(!attached(index0, XDP_ATTACHED_DRV, pass));
	CHECK(!stats(&before) && before.skb == 2 && !before.run);
	CHECK(!inject(1, 64, 0, 3) && !receive(rx, 3, 0, 64));
	CHECK(!stats(&after) && after.skb == 3 && after.run == 1 && after.pass == 1);
	puts("XDP-01 generic, default, driver and hardware refusal OK");
	CHECK(attach(index0, drop, DRV | XDP_FLAGS_REPLACE, drop) < 0);
	CHECK(!attached(index0, XDP_ATTACHED_DRV, pass));
	CHECK(!attach(index0, drop, DRV | XDP_FLAGS_REPLACE, pass));
	close(rx);
	CHECK(!up(index0, 0) && !up(index0, 1));
	rx = listener(index0);
	CHECK(rx >= 0);
	CHECK(!attached(index0, XDP_ATTACHED_DRV, drop));
	CHECK(!inject(1, 64, 0, 4) && !drained(before.dequeued + 2) && !receive(rx, 4, 0, 0));
	CHECK(!attach(index0, -1, DRV, 0));
	union bpf_attr a = { .link_create = {
		.prog_fd = drop, .target_ifindex = index0, .attach_type = BPF_XDP, .flags = DRV,
	} };
	int link = bpf(BPF_LINK_CREATE, &a);
	CHECK(link >= 0 && !attached(index0, XDP_ATTACHED_DRV, drop));
	a = (union bpf_attr){ .link_update = {
		.link_fd = link, .new_prog_fd = pass, .old_prog_fd = pass, .flags = BPF_F_REPLACE,
	} };
	CHECK(bpf(BPF_LINK_UPDATE, &a) < 0);
	CHECK(!attached(index0, XDP_ATTACHED_DRV, drop));
	a.link_update.old_prog_fd = drop;
	CHECK(!bpf(BPF_LINK_UPDATE, &a));
	CHECK(!attached(index0, XDP_ATTACHED_DRV, pass));
	CHECK(!inject(1, 64, 0, 5) && !receive(rx, 5, 0, 64));
	CHECK(!close(link));
	CHECK(!attached(index0, XDP_ATTACHED_NONE, -1));
	close(drop);
	puts("XDP-02 netlink and link replacement, close and down/up OK");
	return 0;
}

static int actions(void)
{
	struct counts a, b;
	CHECK(!stats(&a));
	int acts[] = {XDP_DROP, XDP_ABORTED, 42, XDP_PASS};
	for (unsigned i = 0; i < COUNT(acts); i++) {
		int fd = action(acts[i]);
		CHECK(fd >= 0 && !attach(index0, fd, DRV, 0));
		close(fd);
		CHECK(!inject(1, 64, 0, 10 + i) && !drained(a.dequeued + i + 1));
		CHECK(!receive(rx, 10 + i, 0, acts[i] == XDP_PASS ? 64 : 0));
	}
	CHECK(!stats(&b) && b.run == a.run + 4 && b.skb == a.skb + 1);
	CHECK(b.pass == a.pass + 1 && b.drop == a.drop + 1 && b.aborted == a.aborted + 1);
	CHECK(b.invalid == a.invalid + 1);
	puts("XDP-03 mixed actions before skb OK");
	return 0;
}

static int transmit_check(void)
{
	const struct bpf_insn prog[] = {
		INSN(BPF_LDX | BPF_W | BPF_MEM, 2, 1, 0, 0),
		INSN(BPF_LDX | BPF_W | BPF_MEM, 3, 1, 4, 0),
		INSN(BPF_ALU64 | BPF_MOV | BPF_X, 4, 2, 0, 0),
		INSN(BPF_ALU64 | BPF_ADD | BPF_K, 4, 0, 0, 20),
		INSN(BPF_JMP | BPF_JGT | BPF_X, 4, 3, 7, 0),
		INSN(BPF_LDX | BPF_B | BPF_MEM, 4, 2, 5, 0),
		INSN(BPF_LDX | BPF_B | BPF_MEM, 5, 2, 11, 0),
		INSN(BPF_STX | BPF_B | BPF_MEM, 2, 4, 11, 0),
		INSN(BPF_STX | BPF_B | BPF_MEM, 2, 5, 5, 0),
		INSN(BPF_ST | BPF_B | BPF_MEM, 2, 0, 19, 0x7a),
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_TX), EXIT_INSN,
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_DROP), EXIT_INSN,
	};
	int fd = load(BPF_PROG_TYPE_XDP, prog, COUNT(prog));
	CHECK(fd >= 0 && !attach(index0, fd, DRV, 0));
	close(fd);
	struct counts a, b;
	CHECK(!stats(&a));
	for (int i = 0; i < 3; i++)
		CHECK(!inject(1, 64, i, 0x54) && !drained(a.dequeued + i + 1));
	CHECK(!receive(rx, 0, 0, 0) && !stats(&b));
	CHECK(b.tx == a.tx + 3 && b.tx_error == a.tx_error + 2 && b.skb == a.skb);
	puts("XDP-05 TX, short write and failed write OK");
	return 0;
}

static int redirect_prog(int idx, int map, int key, int cpu)
{
	const struct bpf_insn prog[] = {
		INSN(BPF_LD | BPF_DW | BPF_IMM, 1, map >= 0 ? BPF_PSEUDO_MAP_FD : 0, 0,
		     map >= 0 ? map : idx),
		INSN(0, 0, 0, 0, 0),
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, key),
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, XDP_DROP),
		INSN(BPF_JMP | BPF_CALL, 0, 0, 0, map >= 0 ? BPF_FUNC_redirect_map : BPF_FUNC_redirect),
		EXIT_INSN,
	};
	if (!cpu)
		return load(BPF_PROG_TYPE_XDP, prog, COUNT(prog));
	union bpf_attr attr = {
		.prog_type = BPF_PROG_TYPE_XDP, .expected_attach_type = BPF_XDP_CPUMAP,
		.insns = (uintptr_t)prog, .insn_cnt = COUNT(prog), .license = (uintptr_t)"GPL",
	};
	return bpf(BPF_PROG_LOAD, &attr);
}

static int array(int type, int bytes)
{
	union bpf_attr a = { .map_type = type, .key_size = 4, .value_size = bytes, .max_entries = 2 };
	if (type == BPF_MAP_TYPE_CPUMAP)
		a.max_entries = sysconf(_SC_NPROCESSORS_ONLN);
	return bpf(BPF_MAP_CREATE, &a);
}

static int element(int cmd, int fd, unsigned key, void *value)
{
	union bpf_attr a = { .map_fd = fd, .key = (uintptr_t)&key, .value = (uintptr_t)value };
	return bpf(cmd, &a);
}

static int changed(int idx, int fd)
{
	CHECK(fd >= 0 && !attach(idx, fd, DRV, 0));
	close(fd);
	return 0;
}

static int sent(uint64_t want)
{
	struct counts c;
	for (int i = 0; i < 1000; i++) {
		CHECK(!stats(&c));
		if (c.sent == want)
			return 0;
		usleep(1000);
	}
	printf("XDP target accepted=%llu sent=%llu want=%llu errors=%llu\n",
	       (unsigned long long)c.accepted, (unsigned long long)c.sent,
	       (unsigned long long)want, (unsigned long long)c.send_error);
	return -1;
}

static int redirects(int pass)
{
	int first, second;
	CHECK(!pair_create(&first, &second));
	CHECK(!attach(second, pass, DRV, 0));
	int target = listener(second);
	CHECK(target >= 0);
	struct counts a, b;
	CHECK(!stats(&a));
	const int types[] = {BPF_MAP_TYPE_DEVMAP, BPF_MAP_TYPE_DEVMAP_HASH};
	for (unsigned i = 0; i < COUNT(types); i++) {
		int map = array(types[i], 4);
		CHECK(map >= 0 && !element(BPF_MAP_UPDATE_ELEM, map, 0, &first));
		CHECK(!changed(index0, redirect_prog(0, map, 0, 0)));
		CHECK(!inject(1, 64, 0, 30 + i) && !receive(target, 30 + i, 0, 64));
		CHECK(!changed(index0, redirect_prog(0, map, 1, 0)));
		CHECK(!inject(1, 64, 0, 32 + i) && !drained(a.dequeued + 2 * (i + 1)));
		CHECK(!receive(target, 0, 0, 0));
		close(map);
	}
	CHECK(!changed(index0, redirect_prog(0x123456, -1, 0, 0)));
	CHECK(!inject(1, 64, 0, 34) && !drained(a.dequeued + 5));
	CHECK(!receive(target, 0, 0, 0));
	CHECK(!stats(&b));
	CHECK(b.redirect == a.redirect + 3 && b.redirect_error == a.redirect_error + 1);
	CHECK(b.drop == a.drop + 2 && b.skb == a.skb);
	CHECK(!changed(index0, redirect_prog(first, -1, 0, 0)));
	for (int count = 63; count <= 65; count++) {
		CHECK(!inject(count, 64, 0, 35));
		for (int i = 0; i < count; i++)
			CHECK(!receive(target, 35, i, 64));
		CHECK(!receive(target, 0, 0, 0));
	}
	CHECK(!stats(&b) && b.flush >= a.flush + 6 && b.budget >= a.budget + 2);
	CHECK(!changed(second, redirect_prog(index0, -1, 0, 0)));
	unsigned char packet[64] = {2,0,0,0,0,1, 2,0,0,0,0,2, 0x88,0xb6};
	packet[18] = 36;
	CHECK(!transmit(first, packet, sizeof(packet)) && !sent(b.sent + 1));
	CHECK(!receive(target, 0, 0, 0));
	close(target);
	CHECK(!up(first, 0));
	CHECK(!inject(1, 64, 0, 37) && !drained(b.dequeued + 1));
	for (int i = 0; i < 500; i++) {
		CHECK(!stats(&a));
		if (a.redirect_error > b.redirect_error)
			break;
		usleep(1000);
	}
	CHECK(a.redirect_error == b.redirect_error + 1 && !receive(rx, 0, 0, 0));
	struct request q = link_request(RTM_DELLINK, first);
	CHECK(!netlink(&q, NULL));

	int cpu = sysconf(_SC_NPROCESSORS_ONLN) > 1;
	int map = array(BPF_MAP_TYPE_CPUMAP, 8);
	int prog = redirect_prog(index0, -1, 0, 1);
	unsigned value[2] = {128, prog};
	CHECK(map >= 0 && prog >= 0);
	CHECK(!element(BPF_MAP_UPDATE_ELEM, map, cpu, value));
	CHECK(!changed(index0, redirect_prog(0, map, cpu, 0)));
	CHECK(!inject(8, 64, 0, 38) && !sent(a.sent + 8));
	CHECK(!stats(&b) && (!cpu || b.remote >= a.remote + 8));
	CHECK(!attach(index0, pass, DRV, 0));
	close(prog);
	close(map);
	puts("XDP-06 devmap, hash, direct, reverse, misses, down and cpumap OK");
	return 0;
}

static int budgets(void)
{
	struct counts a, b;
	CHECK(!changed(index0, action(XDP_DROP)));
	CHECK(!stats(&a));
	unsigned n = 0;
	for (int i = 0; i < 3; i++) {
		int count = 63 + i;
		n += count;
		CHECK(!inject(count, 64, 0, 40) && !drained(a.dequeued + n));
	}
	CHECK(!inject(192, 64, 0, 41) && !drained(a.dequeued + n + 192));
	CHECK(!inject(2, 64, 3, 42) && !drained(a.dequeued + n + 194));
	CHECK(!receive(rx, 0, 0, 0));
	CHECK(!stats(&b) && b.mismatch == a.mismatch + 1 && b.drop == a.drop + n + 193);
	CHECK(b.run == a.run + n + 193 && b.budget >= a.budget + 5 && b.skb == a.skb);
	CHECK(!attach(index0, -1, DRV, 0));
	puts("XDP-07 DROP/REDIRECT budget 63/64/65 and length mismatch OK");
	return 0;
}

static int mtu_set(unsigned value)
{
	struct request q = link_request(RTM_NEWLINK, index0);
	add(&q, IFLA_MTU, &value, sizeof(value));
	return netlink(&q, NULL);
}

#define MOVI(r, v) INSN(BPF_ALU64 | BPF_MOV | BPF_K, r, 0, 0, v)
#define MOVR(r, s) INSN(BPF_ALU64 | BPF_MOV | BPF_X, r, s, 0, 0)
#define ADDI(r, v) INSN(BPF_ALU64 | BPF_ADD | BPF_K, r, 0, 0, v)
#define LDW(r, s, off) INSN(BPF_LDX | BPF_W | BPF_MEM, r, s, off, 0)
#define STW(r, off, v) INSN(BPF_ST | BPF_W | BPF_MEM, r, 0, off, v)
#define STORE(r, s, off) INSN(BPF_STX | BPF_W | BPF_MEM, r, s, off, 0)
#define BPF_CALL_ID(name) INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_##name)
#define LOOKUP(fd) STW(10, -4, 0), MOVR(2, 10), ADDI(2, -4), \
	INSN(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, fd), \
	INSN(0, 0, 0, 0, 0), BPF_CALL_ID(map_lookup_elem)

static int tc_link(const struct bpf_insn *ins, int count, int type)
{
	static char log[8192];
	union bpf_attr a = {
		.prog_type = BPF_PROG_TYPE_SCHED_CLS, .expected_attach_type = type,
		.log_level = 1, .log_buf = (uintptr_t)log, .log_size = sizeof(log),
		.insns = (uintptr_t)ins, .insn_cnt = count, .license = (uintptr_t)"GPL",
	};
	int fd = bpf(BPF_PROG_LOAD, &a);
	if (fd < 0)
		puts(log);
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SCHED_CLS, xdp_jit));
	a = (union bpf_attr){ .link_create = {
		.prog_fd = fd, .target_ifindex = index0, .attach_type = type,
	} };
	int link = bpf(BPF_LINK_CREATE, &a);
	close(fd);
	CHECK(link >= 0);
	return link;
}

static int adjustments(void)
{
	int map = array(BPF_MAP_TYPE_ARRAY, 24);
	CHECK(map >= 0);
	const struct bpf_insn xdp[] = {
		MOVR(6, 1), LOOKUP(map),
		INSN(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 9, 0),
		MOVR(7, 0), LDW(8, 6, 12), STORE(7, 8, 0), LDW(8, 6, 16), STORE(7, 8, 4),
		BPF_CALL_ID(get_smp_processor_id), STORE(7, 0, 8), STW(7, 12, XDP_PASS), STW(7, 16, 1),
		MOVR(1, 6), MOVI(2, 4), BPF_CALL_ID(xdp_adjust_head),
		MOVR(1, 6), MOVI(2, -2), BPF_CALL_ID(xdp_adjust_tail),
		MOVR(1, 6), MOVI(2, -4), BPF_CALL_ID(xdp_adjust_meta),
		LDW(2, 6, 8), LDW(3, 6, 0), MOVR(4, 2), ADDI(4, 4),
		INSN(BPF_JMP | BPF_JGT | BPF_X, 4, 3, 3, 0),
		INSN(BPF_ST | BPF_H | BPF_MEM, 2, 0, 0, 0x7541), MOVI(0, XDP_PASS), EXIT_INSN,
		MOVI(0, XDP_ABORTED), EXIT_INSN,
	};
	const struct bpf_insn tc[] = {
		LDW(2, 1, __builtin_offsetof(struct __sk_buff, data_meta)),
		LDW(3, 1, __builtin_offsetof(struct __sk_buff, data)),
		MOVR(4, 2), ADDI(4, 4),
		INSN(BPF_JMP | BPF_JGT | BPF_X, 4, 3, 9, 0),
		INSN(BPF_LDX | BPF_H | BPF_MEM, 6, 2, 0, 0), LOOKUP(map),
		INSN(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1, 0),
		STORE(0, 6, 20), MOVI(0, 0), EXIT_INSN,
	};
	int link = tc_link(tc, COUNT(tc), BPF_TCX_INGRESS);
	CHECK(link >= 0);
	CHECK(!changed(index0, load(BPF_PROG_TYPE_XDP, xdp, COUNT(xdp))));
	unsigned char cmd[22 + 68] = { [12]=0x88,[13]=0xb5,[14]=1,[16]=68,[17]=4,
		[26]=2,[31]=1,[32]=2,[37]=2,[38]=0x88,[39]=0xb6,[44]=55 };
	CHECK(!transmit(index0, cmd, sizeof(cmd)));
	CHECK(!receive(rx, 55, 0, 62));
	uint32_t result[6] = {};
	CHECK(!element(BPF_MAP_LOOKUP_ELEM, map, 0, result));
	CHECK(result[0] == (unsigned)index0 && !result[1] && !result[2]);
	CHECK(result[3] == XDP_PASS && result[4] == 1 && result[5] == 0x7541);
	close(link);
	close(map);
	return 0;
}

static int load_stage(int type, int hook, int map, int key, int verdict)
{
	const struct bpf_insn f[] = {
		STW(10,-4,key), MOVR(2,10), ADDI(2,-4),
		INSN(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map),
		INSN(0,0,0,0,0), BPF_CALL_ID(map_lookup_elem),
		INSN(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0), MOVI(1,1),
		INSN(BPF_STX | BPF_ATOMIC | BPF_W,0,1,0,BPF_ADD),
		MOVI(0,verdict), EXIT_INSN,
	};
	return load_hook(type, hook, f, COUNT(f));
}

static int stage(int type, int hook, int map, int key, int verdict)
{
	int fd = load_stage(type, hook, map, key, verdict);
	CHECK(fd >= 0 && !execution_mode(fd, type, xdp_jit));
	return fd;
}

static int chain(unsigned char *cmd, int size, int udp)
{
	for (int drop = 4; drop >= 0; drop--) {
		union bpf_attr a = { .map_type = BPF_MAP_TYPE_ARRAY, .key_size = 4,
				     .value_size = 4, .max_entries = 4 };
		int map = bpf(BPF_MAP_CREATE, &a);
		CHECK(map >= 0);
		int prog = stage(BPF_PROG_TYPE_XDP, 0, map, 0, drop == 0 ? XDP_DROP : XDP_PASS);
		CHECK(!changed(index0, prog));
		prog = stage(BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS, map, 1, drop == 1 ? TCX_DROP : TCX_PASS);
		a = (union bpf_attr){ .link_create = { .prog_fd = prog, .target_ifindex = index0,
						      .attach_type = BPF_TCX_INGRESS } };
		int tc = bpf(BPF_LINK_CREATE, &a);
		CHECK(tc >= 0 && !close(prog));
		prog = stage(BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER, map, 2, drop != 2);
		a = (union bpf_attr){ .link_create = { .prog_fd = prog, .attach_type = BPF_NETFILTER,
			.netfilter = { .pf = AF_INET, .hooknum = NF_INET_LOCAL_IN } } };
		int nf = bpf(BPF_LINK_CREATE, &a);
		CHECK(nf >= 0 && !close(prog));
		prog = stage(BPF_PROG_TYPE_SOCKET_FILTER, 0, map, 3, drop == 3 ? 0 : 128);
		CHECK(!setsockopt(udp, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog)) && !close(prog));
		struct pollfd p = { .fd = udp, .events = POLLIN };
		unsigned char data[4];
		struct counts c;
		cmd[22 + 14 + 31] = drop;
		CHECK(!stats(&c) && !transmit(index0, cmd, size) && !drained(c.dequeued + 1));
		CHECK(poll(&p, 1, drop == 4 ? 500 : 15) == (drop == 4));
		if (drop == 4)
			CHECK(recv(udp, data, sizeof(data), MSG_DONTWAIT) == 4 &&
			      !memcmp(data, "TES", 3) && data[3] == drop);
		int counts[4];
		for (int i = 0; i < 4; i++) {
			CHECK(!element(BPF_MAP_LOOKUP_ELEM, map, i, counts + i));
			CHECK(counts[i] == (i <= drop));
		}
		printf("XDP chain drop=%d hits=%d/%d/%d/%d\n", drop, counts[0], counts[1], counts[2], counts[3]);
		CHECK(!setsockopt(udp, SOL_SOCKET, SO_DETACH_BPF, &prog, sizeof(prog)));
		close(tc);
		close(nf);
		close(map);
		CHECK(!attach(index0, -1, DRV, 0));
	}
	return 0;
}

static uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int benchmark(int original)
{
	const char *names[] = { "none", "generic", "pass", "drop", "tx", "redirect", "map" };
	enum { BATCH = 32, SAMPLES = 32, TOTAL = SAMPLES * BATCH };
	int first = -1, second = -1, target = -1, map = -1;
	if (!original) {
		CHECK(!pair_create(&first, &second) && !changed(second, action(XDP_PASS)));
		target = listener(second);
		map = array(BPF_MAP_TYPE_ARRAY, 4);
		CHECK(target >= 0 && map >= 0);
	}
	for (unsigned m = 0; m < (original ? 1u : COUNT(names)); m++) {
		int flags = m == 1 ? XDP_FLAGS_SKB_MODE : DRV, fd = -1;
		uint64_t load_ns = 0;
		if (m) {
			uint64_t start = now_ns();
			if (m == 5)
				fd = redirect_prog(first, -1, 0, 0);
			else if (m == 6)
				fd = load_stage(BPF_PROG_TYPE_XDP, 0, map, 0, XDP_PASS);
			else
				fd = action(m == 3 ? XDP_DROP : m == 4 ? XDP_TX : XDP_PASS);
			load_ns = now_ns() - start;
			CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_XDP, xdp_jit));
			CHECK(!attach(index0, fd, flags, 0));
		}
		struct counts a = {}, b = {};
		CHECK(original || !stats(&a));
		unsigned char marker[64] = { [12] = 0x88, [13] = 0xb9, [14] = m };
		CHECK(!transmit(index0, marker, sizeof(marker)));
		uint64_t start = now_ns(), max = 0;
		for (int n = 0; n < SAMPLES; n++) {
			uint64_t t = now_ns();
			CHECK(!inject(BATCH, 64, 0, 90 + m));
			if (m == 3 || m == 4) {
				uint64_t want = (n + 1) * BATCH;
				do {
					CHECK(!stats(&b) && now_ns() - t < 1000000000);
					if ((m == 3 ? b.drop - a.drop : b.tx - a.tx) == want)
						break;
					sched_yield();
				} while (1);
			} else {
				for (int seq = 0; seq < BATCH; seq++)
					CHECK(!receive(m == 5 ? target : rx, 90 + m, seq, 64));
			}
			t = now_ns() - t;
			if (t > max)
				max = t;
		}
		uint64_t elapsed = now_ns() - start;
		marker[15] = 1;
		CHECK(!transmit(index0, marker, sizeof(marker)));
		if (!original) {
			CHECK(!stats(&b) && b.dequeued - a.dequeued == TOTAL);
			CHECK(b.skb - a.skb == (m < 3 || m == 6 ? TOTAL : 0));
			CHECK(b.tx_error == a.tx_error && b.redirect_error == a.redirect_error &&
			      b.nomem == a.nomem && b.pass_error == a.pass_error);
			CHECK(b.drop - a.drop == (m == 3 ? TOTAL : 0));
			if (m == 6) {
				int count;
				CHECK(!element(BPF_MAP_LOOKUP_ELEM, map, 0, &count) && count == TOTAL);
			}
		}
		printf("XDP-10 mode=%s load_ns=%llu pps=%llu max_batch_ns=%llu skb=%d drop=%llu\n",
		       original ? "original" : names[m], (unsigned long long)load_ns,
		       (unsigned long long)(TOTAL * 1000000000ULL / elapsed), (unsigned long long)max,
		       original ? -1 : (int)(b.skb - a.skb), (unsigned long long)(b.drop - a.drop));
		if (m) {
			CHECK(!attach(index0, -1, flags, 0));
			close(fd);
		}
	}
	if (!original) {
		struct request q = link_request(RTM_DELLINK, first);
		CHECK(!netlink(&q, NULL));
		close(map);
		close(target);
	}
	return 0;
}

static int protocol_checks(int layers)
{
	unsigned char cmd[22 + 64] = { [12]=0x88,[13]=0xb5,[14]=1,[16]=64,[17]=4,
		[22]=2,[27]=1,[28]=2,[33]=2,[34]=0x81,[35]=0,[37]=7,
		[38]=0x88,[39]=0xb6,[44]=56 };
	CHECK(!transmit(index0, cmd, sizeof(cmd)) && !receive(rx, 56, 0, 60));
	unsigned char *f = cmd + 22;
	f[12] = 0x86; f[13] = 0xdd;
	memset(f + 14, 0, 50);
	f[14] = 0x60; f[19] = 10; f[20] = 59; f[21] = 64;
	f[22] = f[38] = 0xfe; f[23] = f[39] = 0x80; f[37] = 2; f[53] = 1;
	int ip6 = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IPV6));
	CHECK(ip6 >= 0 && !transmit(index0, cmd, sizeof(cmd)));
	unsigned char data[256];
	struct pollfd p = { .fd = ip6, .events = POLLIN };
	for (;;) {
		CHECK(poll(&p, 1, 500) == 1);
		if (recv(ip6, data, sizeof(data), 0) == 64 && !memcmp(f, data, 64))
			break;
	}
	close(ip6);
	int udp = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr = { .ifr_name = "eth0" };
	struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = htons(31415),
				     .sin_addr.s_addr = htonl(0x0a00020f) };
	memcpy(&ifr.ifr_addr, &local, sizeof(local));
	CHECK(udp >= 0 && !ioctl(udp, SIOCSIFADDR, &ifr));
	CHECK(!bind(udp, (void *)&local, sizeof(local)));
	unsigned char ip[] = { 0x45,0,0,32,0,0,0,0,64,17,0,0,10,0,2,2,10,0,2,15,
			       0x34,0x56,0x7a,0xb7,0,12,0,0,'T','E','S','T' };
	unsigned sum = 0;
	for (int i = 0; i < 20; i += 2)
		sum += ip[i] * 256 + ip[i + 1];
	sum = (sum & 65535) + (sum >> 16);
	ip[10] = ~sum >> 8; ip[11] = ~sum;
	f[12] = 8; f[13] = 0;
	memcpy(f + 14, ip, sizeof(ip));
	if (layers) {
		CHECK(!chain(cmd, sizeof(cmd), udp));
		close(udp);
		return 0;
	}
	p.fd = udp;
	CHECK(!transmit(index0, cmd, sizeof(cmd)) && poll(&p, 1, 500) == 1);
	CHECK(recv(udp, data, sizeof(data), 0) == 4 && !memcmp(data, "TEST", 4));
	struct counts a;
	CHECK(!stats(&a));
	f[24] ^= 1;
	CHECK(!transmit(index0, cmd, sizeof(cmd)) && !drained(a.dequeued + 1));
	CHECK(!poll(&p, 1, 30));
	f[24] ^= 1;
	f[40] = 1; /* corrupt the UDP checksum with a valid IP header */
	CHECK(!transmit(index0, cmd, sizeof(cmd)) && !drained(a.dequeued + 2));
	poll(&p, 1, 30);
	CHECK(recv(udp, data, sizeof(data), MSG_DONTWAIT) == -1 && errno == EAGAIN);
	close(udp);
	return 0;
}

static int boundaries(int pass)
{
	CHECK(!mtu_set(5000) && attach(index0, pass, DRV, 0) < 0);
	CHECK(!attached(index0, XDP_ATTACHED_NONE, -1));
	CHECK(!inject(1, 4096, 0, 51) && !receive(rx, 51, 0, 4096));
	CHECK(!mtu_set(1500) && !attach(index0, pass, DRV, 0));
	CHECK(mtu_set(5000) < 0 && !attached(index0, XDP_ATTACHED_DRV, pass));
	int lo = 1500, hi = 5000;
	while (hi > lo + 1) {
		int mid = (hi + lo) / 2;
		if (!mtu_set(mid))
			lo = mid;
		else
			hi = mid;
	}
	CHECK(!mtu_set(lo) && mtu_set(lo + 1) < 0);
	struct counts a, b;
	CHECK(!stats(&a));
	CHECK(!inject(1, lo + 18, 0, 52) && !receive(rx, 52, 0, lo + 18));
	CHECK(!inject(1, lo + 19, 0, 53) && !drained(a.dequeued + 2));
	CHECK(!inject(1, 10, 0, 54) && !drained(a.dequeued + 3));
	CHECK(!stats(&b) && b.long_frame == a.long_frame + 1 && b.short_frame == a.short_frame + 1);
	CHECK(b.run == a.run + 1 && b.skb == a.skb + 1);
	CHECK(!mtu_set(1500) && !protocol_checks(0) && !adjustments());
	CHECK(!attach(index0, -1, DRV, 0));
	printf("XDP-04 head/tail/meta, TC ingress, VLAN, IP, checksum and MTU=%d OK\n", lo);
	return 0;
}

static int tx_without_tc(void)
{
	const struct bpf_insn tc[] = {
		LDW(2, 1, __builtin_offsetof(struct __sk_buff, protocol)),
		MOVI(0, 0),
		INSN(BPF_JMP | BPF_JNE | BPF_K, 2, 0, 1, htons(0x88b6)),
		MOVI(0, 2), EXIT_INSN,
	};
	int link = tc_link(tc, COUNT(tc), BPF_TCX_EGRESS);
	CHECK(link >= 0);
	unsigned char data[64] = {2,0,0,0,0,2, 2,0,0,0,0,1, 0x88,0xb6};
	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_ifindex = index0,
				    .sll_protocol = htons(0x88b6) };
	/* The ordinary send is blocked. The XDP_TX copy must reach the peer. */
	sendto(control, data, sizeof(data), 0, (void *)&addr, sizeof(addr));
	CHECK(!transmit_check());
	close(link);
	return 0;
}

static int pin(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

static int ordinary(int *step, int cpu)
{
	unsigned char frame[64] = {2,0,0,0,0,2, 2,0,0,0,0,1, 0x88,0xb8};
	CHECK(!pin(cpu));
	for (unsigned i = 0; i < 128; i++) {
		while (__atomic_load_n(step, __ATOMIC_ACQUIRE) <= (int)(i / 16))
			sched_yield();
		frame[14] = i;
		CHECK(!transmit(index0, frame, sizeof(frame)));
	}
	return 0;
}

static int concurrency(void)
{
	int *step = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
	int cpu = sysconf(_SC_NPROCESSORS_ONLN) > 1;
	struct counts a, b;
	CHECK(step != MAP_FAILED && !stats(&a));
	CHECK(!pin(0));
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(ordinary(step, cpu) ? 1 : 0);
	for (int i = 0; i < 8; i++) {
		CHECK(!changed(index0, action(i & 1 ? XDP_DROP : XDP_TX)));
		__atomic_store_n(step, i + 1, __ATOMIC_RELEASE);
		CHECK(!inject(16, 64, 0, 60));
		CHECK(!drained(a.dequeued + 16 * (i + 1)));
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	munmap(step, 4096);
	CHECK(!receive(rx, 0, 0, 0));
	CHECK(!stats(&b) && b.tx == a.tx + 64 && b.drop == a.drop + 64);
	CHECK(b.tx_error == a.tx_error && b.accepted == b.sent + b.send_error + b.cancelled);
	CHECK(b.run == b.pass + b.tx + b.aborted + b.invalid + b.drop + b.redirect);
	CHECK(b.dequeued == b.run + b.short_frame + b.long_frame + b.nomem + b.mismatch + 3);
	CHECK(b.full == 1 && !b.pass_error && !b.send_error && !b.error);
	for (int i = 0; i < 16; i++) {
		CHECK(!up(index0, 0));
		CHECK(!changed(index0, action(XDP_PASS)));
		CHECK(!up(index0, 1));
		CHECK(!attach(index0, -1, DRV, 0));
	}
	printf("XDP-08 cpu=%d queue, ordinary TX, replace and restart OK rx=%llu run=%llu skb=%llu\n",
	       cpu, (unsigned long long)b.dequeued, (unsigned long long)b.run, (unsigned long long)b.skb);
	return 0;
}

static int isolated_pair(int pass)
{
	int a, b;
	CHECK(!unshare(CLONE_NEWNET));
	CHECK(!if_nametoindex("eth0") && !pair_create(&a, &b));
	CHECK(!attach(b, pass, DRV, 0) && !attached(b, XDP_ATTACHED_DRV, pass));
	CHECK(!attach(b, -1, DRV, 0));
	return 0;
}

static int arp_checks(int wt)
{
	struct ifreq req = { .ifr_name = "eth0" };
	CHECK(!ioctl(control, SIOCGIFHWADDR, &req));
	unsigned char f[60] = {
		0xff,0xff,0xff,0xff,0xff,0xff, 0,0,0,0,0,0, 8,6, 0,1,8,0,6,4,0,1,
		[28] = 10, [29] = wt ? 20 : 0, [30] = wt ? 0 : 2, [31] = 15,
		[38] = 10, [39] = wt ? 20 : 0, [40] = wt ? 0 : 2, [41] = wt ? 1 : 2,
	};
	memcpy(f + 6, req.ifr_hwaddr.sa_data, 6);
	memcpy(f + 22, f + 6, 6);
	int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
	CHECK(fd >= 0);
	for (int i = 0; i < 4; i++) {
		if (i == 1 || i == 2)
			CHECK(!changed(index0, action(i == 1 ? XDP_PASS : XDP_DROP)));
		if (i == 3)
			CHECK(!attach(index0, -1, DRV, 0));
		struct counts a, b;
		CHECK(!stats(&a));
		int reply = 0;
		for (int retry = 0; retry < 5; retry++) {
			CHECK(!transmit(index0, f, sizeof(f)));
			struct pollfd p = { .fd = fd, .events = POLLIN };
			if (poll(&p, 1, 300) == 1) {
				unsigned char r[128];
				if (recv(fd, r, sizeof(r), MSG_DONTWAIT) >= 42 && r[21] == 2 &&
				    !memcmp(r + 28, f + 38, 4) && !memcmp(r + 32, f + 6, 6))
					reply = 1;
			}
			CHECK(!stats(&b));
			if (reply || b.drop > a.drop)
				break;
		}
		CHECK(reply == (i != 2));
		CHECK(i == 1 ? b.pass > a.pass : i == 2 ? b.drop > a.drop : b.run == a.run);
	}
	close(fd);
	puts("XDP ARP pass, drop and detach OK");
	return 0;
}

int kwxdp_checks(int net, int jit)
{
	xdp_jit = jit;
	index0 = if_nametoindex("eth0");
	CHECK(index0 > 0 && !up(index0, 1));
	control = socket(AF_PACKET, SOCK_RAW, 0);
	rx = listener(index0);
	CHECK(control >= 0 && rx >= 0);
	if (net == 4 || net == 5)
		return arp_checks(net == 5);
	if (net == 2)
		return benchmark(1);
	if (net == 3) {
		CHECK(!inject(1, 64, 0, 1) && !receive(rx, 1, 0, 64));
		CHECK(!inject(1, 64, 0, 2) && !receive(rx, 2, 0, 64));
		int pass = action(XDP_PASS);
		CHECK(pass >= 0 && !execution_mode(pass, BPF_PROG_TYPE_XDP, jit));
		CHECK(!modes(pass) && !protocol_checks(1));
		CHECK(!changed(index0, action(XDP_TX)));
		CHECK(!inject(1, 64, 0, 7) && !drained(13) && !receive(rx, 0, 0, 0));
		CHECK(!attach(index0, -1, DRV, 0));
		close(pass);
		close(rx);
		close(control);
		puts("PASS native XDP chain");
		return 0;
	}
	if (net) {
		/* Parallel Node VMs hold their first map across the RX barrier. */
		union bpf_attr a = { .map_id = 1 };
		CHECK(bpf(BPF_MAP_GET_FD_BY_ID, &a) == -1 && errno == ENOENT);
		int map = array(BPF_MAP_TYPE_ARRAY, 4), marker = sysconf(_SC_NPROCESSORS_ONLN);
		CHECK(map >= 0 && !element(BPF_MAP_UPDATE_ELEM, map, 0, &marker));
		CHECK(!inject(1, 64, 0, 1) && !receive(rx, 1, 0, 64));
		CHECK(!changed(index0, action(XDP_PASS)));
		CHECK(!inject(1, 64, 0, 2) && !receive(rx, 2, 0, 64));
		CHECK(!protocol_checks(0));
		CHECK(!changed(index0, action(XDP_TX)));
		CHECK(!inject(1, 64, 0, 3) && !drained(8));
		CHECK(!receive(rx, 0, 0, 0));
		int copy = bpf(BPF_MAP_GET_FD_BY_ID, &a), value;
		CHECK(copy >= 0 && !element(BPF_MAP_LOOKUP_ELEM, copy, 0, &value) && value == marker);
		close(copy);
		close(map);
		puts("XDP host device PASS");
		return 0;
	}
	CHECK(!inject(2, 64, 0, 1) && !receive(rx, 1, 1, 64));
	struct counts baseline;
	CHECK(!stats(&baseline) && baseline.nomem == 1 && baseline.dequeued == 2);
	CHECK(baseline.accepted == 64 && baseline.sent == 64 && baseline.full == 1);
	int pass = action(XDP_PASS);
	CHECK(pass >= 0 && !execution_mode(pass, BPF_PROG_TYPE_XDP, xdp_jit));
	CHECK(!attach(index0, pass, XDP_FLAGS_SKB_MODE, 0));
	CHECK(!attached(index0, XDP_ATTACHED_SKB, pass));
	CHECK(!inject(1, 64, 0, 2) && !receive(rx, 2, 0, 64));
	CHECK(!attach(index0, -1, XDP_FLAGS_SKB_MODE, 0));
	CHECK(!attached(index0, XDP_ATTACHED_NONE, -1));
	puts("XDP baseline and generic PASS");
	CHECK(!modes(pass));
	CHECK(!actions());
	CHECK(!tx_without_tc());
	CHECK(!redirects(pass));
	CHECK(!budgets());
	CHECK(!boundaries(pass));
	CHECK(!concurrency());
	close(rx); /* Link down leaves ENETDOWN pending on the original packet socket. */
	rx = listener(index0);
	CHECK(rx >= 0);
	CHECK(!protocol_checks(1) && !benchmark(0));
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(isolated_pair(pass) ? 1 : 0);
	int status;
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	CHECK(!if_nametoindex("xp0") && !attached(index0, XDP_ATTACHED_NONE, -1));
	close(pass);
	close(rx);
	close(control);
	return 0;
}
