/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef KWXDP_H
#define KWXDP_H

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

static int index0, control, rx;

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

static int tagged_redirect(int map, unsigned tag)
{
	struct bpf_insn ins[] = {
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_PASS),
		INSN(BPF_LDX | BPF_MEM | BPF_W, 2, 1, __builtin_offsetof(struct xdp_md, data), 0),
		INSN(BPF_LDX | BPF_MEM | BPF_W, 3, 1, __builtin_offsetof(struct xdp_md, data_end), 0),
		INSN(BPF_ALU64 | BPF_MOV | BPF_X, 4, 2, 0, 0),
		INSN(BPF_ALU64 | BPF_ADD | BPF_K, 4, 0, 0, 19),
		INSN(BPF_JMP | BPF_JGT | BPF_X, 4, 3, 9, 0),
		INSN(BPF_LDX | BPF_MEM | BPF_H, 3, 2, 12, 0),
		INSN(BPF_JMP | BPF_JNE | BPF_K, 3, 0, 7, 0xb688),
		INSN(BPF_LDX | BPF_MEM | BPF_B, 3, 2, 18, 0),
		INSN(BPF_JMP | BPF_JNE | BPF_K, 3, 0, 5, tag),
		INSN(BPF_LDX | BPF_MEM | BPF_W, 2, 1, __builtin_offsetof(struct xdp_md, rx_queue_index), 0),
		INSN(BPF_LD | BPF_DW | BPF_IMM, 1, map >= 0 ? BPF_PSEUDO_MAP_FD : 0, 0,
		     map >= 0 ? map : index0),
		INSN(0, 0, 0, 0, 0),
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, XDP_PASS),
		INSN(BPF_JMP | BPF_CALL, 0, 0, 0, map >= 0 ? BPF_FUNC_redirect_map : BPF_FUNC_redirect),
		EXIT_INSN,
	};
	if (map < 0)
		ins[10] = (struct bpf_insn)INSN(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 0);
	return load(BPF_PROG_TYPE_XDP, ins, COUNT(ins));
}

#endif
