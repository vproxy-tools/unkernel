/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "kwxdp.h"
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

/* Keep the exercise objects intact, including incomplete functions. Load
 * only the selected entry point so an unrelated exercise cannot mask it.
 */
enum effect { PASS, DROP, COUNT_PASS, PIN, BAD_PARSE, ICMP, REWRITE, REDIRECT, GROW, ECHO };
static const struct lesson {
	const char *file, *entry;
	enum effect effect;
} lessons[] = {
	{"basic01", "xdp_prog_simple", PASS},
	{"basic02", "xdp_drop_func", DROP},
	{"basic02", "xdp_pass_func", PASS},
	{"basic03", "xdp_stats1_func", COUNT_PASS},
	{"basic04", "xdp_pass_func", PIN},
	{"packet01", "xdp_parser_func", BAD_PARSE},
	{"packet02", "xdp_parser_func", ICMP},
	{"packet02", "xdp_port_rewrite_func", PASS},
	{"solution02", "xdp_patch_ports_func", REWRITE},
	{"packet03", "xdp_redirect_map_func", REDIRECT},
	{"packet03", "xdp_icmp_echo_func", ECHO},
	{"experiment01", "tailgrow_pass", GROW},
};

static int frame(int fd, unsigned char *data, int size)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	CHECK(poll(&p, 1, size ? 1000 : 40) == !!size);
	if (size)
		CHECK(recv(fd, data, 128, MSG_DONTWAIT) == size);
	return 0;
}

static int run_lesson(const struct lesson *l, int idx, int src, int jit)
{
	char path[64];
	unsigned char pkt[64] = {2,0,0,0,0,1, 2,0,0,0,0,2, 0x88,0xb6};
	unsigned char data[128];
	int fd, map, dst;
	enum effect effect = l->effect;
	if (effect == GROW)
		idx = index0;
	int target = idx;
	snprintf(path, sizeof(path), "%s.o", l->file);
	printf("T04 %s %s\n", l->file, l->entry);
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	CHECK(obj && !libbpf_get_error(obj));
	struct bpf_program *p, *prog = bpf_object__find_program_by_name(obj, l->entry);
	CHECK(prog);
	bpf_object__for_each_program(p, obj) {
		CHECK(!bpf_program__set_autoload(p, p == prog));
	}
	struct bpf_map *m;
	bpf_object__for_each_map(m, obj) {
		CHECK(!bpf_map__set_pin_path(m, NULL));
	}
	CHECK(!bpf_program__set_type(prog, BPF_PROG_TYPE_XDP));
	int err = bpf_object__load(obj);
	if (effect == BAD_PARSE) {
		CHECK(err == -EACCES);
		bpf_object__close(obj);
		puts("T04 packet01 incomplete bounds check rejected");
		return 0;
	}
	CHECK(!err);
	fd = bpf_program__fd(prog);
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_XDP, jit));
	if (effect == ECHO) {
		pkt[12] = 8;
		pkt[13] = 0;
		pkt[14] = 0x45;
		pkt[17] = 50;
		pkt[23] = IPPROTO_ICMP;
		pkt[34] = 8;
		LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = pkt, .data_size_in = sizeof(pkt),
			    .data_out = data, .data_size_out = sizeof(data));
		CHECK(!bpf_prog_test_run_opts(fd, &opts) && opts.retval == XDP_TX);
		/* The unmodified exercise leaves the address swaps empty. */
		CHECK(opts.data_size_out == 64 && !memcmp(data, pkt, 64));
		bpf_object__close(obj);
		return 0;
	}
	map = bpf_object__find_map_fd_by_name(obj, "xdp_stats_map");
	if (effect == PIN)
		CHECK(!bpf_obj_pin(map, "/sys/fs/bpf/lesson"));
	if (effect == REDIRECT) {
		unsigned char dest[6] = {2,0,0,0,0,9};
		int params = bpf_object__find_map_fd_by_name(obj, "redirect_params");
		int dev = bpf_object__find_map_fd_by_name(obj, "tx_port");
		CHECK(!named_pair(&dst, &target, "veth-out", "veth-in"));
		struct bpf_insn pass[] = { INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, XDP_PASS),
					   EXIT_INSN };
		int peer = load(BPF_PROG_TYPE_XDP, pass, COUNT(pass));
		CHECK(peer >= 0 && !execution_mode(peer, BPF_PROG_TYPE_XDP, jit));
		CHECK(!attach(target, peer, XDP_FLAGS_DRV_MODE, -1));
		close(peer);
		CHECK(!bpf_map_update_elem(params, pkt + 6, dest, BPF_ANY));
		CHECK(!element(BPF_MAP_UPDATE_ELEM, dev, 0, &dst));
	}
	CHECK(!attach(idx, fd, XDP_FLAGS_DRV_MODE, -1));
	CHECK(!attached(idx, XDP_ATTACHED_DRV, fd));
	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_protocol = htons(effect == GROW ? 0x88b6 : ETH_P_ALL),
				    .sll_ifindex = target };
	rx = socket(AF_PACKET, SOCK_RAW, 0);
	CHECK(rx >= 0 && !bind(rx, (void *)&addr, sizeof(addr)));
	if (effect == ICMP) {
		pkt[12] = 8;
		pkt[13] = 0;
		pkt[14] = 0x45;
		pkt[17] = 50;
		pkt[23] = IPPROTO_ICMP;
		pkt[34] = 8;
		CHECK(!transmit(src, pkt, sizeof(pkt)) && !frame(rx, data, 0));
		pkt[41] = 1;
	} else if (effect == REWRITE) {
		pkt[12] = 8;
		pkt[13] = 0;
		pkt[14] = 0x45;
		pkt[17] = 50;
		pkt[23] = IPPROTO_UDP;
		pkt[37] = 50;
		pkt[39] = 30;
		pkt[41] = 2;
	}
	if (effect == GROW) {
		CHECK(!inject(1, 64, 0, 88));
		CHECK(!receive(rx, 88, 0, 74));
	} else {
		CHECK(!transmit(src, pkt, sizeof(pkt)));
	}
	if (effect == DROP || effect == GROW) {
		CHECK(!frame(rx, data, 0));
	} else {
		CHECK(!frame(rx, data, 64));
		if (effect == REDIRECT)
			pkt[5] = 9;
		if (effect == REWRITE) {
			pkt[37]--;
			pkt[41]++;
		}
		CHECK(!memcmp(data, pkt, 64));
	}
	close(rx);
	if (effect == REDIRECT)
		CHECK(!attach(target, -1, XDP_FLAGS_DRV_MODE, -1));
	CHECK(!attach(idx, -1, XDP_FLAGS_DRV_MODE, -1));
	if (effect == COUNT_PASS) {
		uint64_t count;
		CHECK(!element(BPF_MAP_LOOKUP_ELEM, map, XDP_PASS, &count) && count == 1);
	}
	bpf_object__close(obj);
	if (effect == PIN) {
		uint64_t counts[64][2] = {}, pkts = 0, bytes = 0;
		CHECK(libbpf_num_possible_cpus() > 0 && libbpf_num_possible_cpus() <= 64);
		map = bpf_obj_get("/sys/fs/bpf/lesson");
		CHECK(map >= 0 && !unlink("/sys/fs/bpf/lesson"));
		CHECK(!element(BPF_MAP_LOOKUP_ELEM, map, XDP_PASS, counts));
		for (unsigned i = 0; i < COUNT(counts); i++) {
			pkts += counts[i][0];
			bytes += counts[i][1];
		}
		CHECK(pkts == 1 && bytes == 64);
		close(map);
	}
	return 0;
}

static int metadata(int jit)
{
	struct bpf_object *obj = bpf_object__open_file("meta.o", NULL);
	CHECK(obj && !libbpf_get_error(obj));
	struct bpf_program *x = bpf_object__find_program_by_name(obj, "_xdp_mark");
	struct bpf_program *t = bpf_object__find_program_by_name(obj, "_tc_mark");
	CHECK(x && t && !bpf_program__set_type(x, BPF_PROG_TYPE_XDP));
	CHECK(!bpf_program__set_type(t, BPF_PROG_TYPE_SCHED_CLS));
	CHECK(!bpf_program__set_expected_attach_type(t, BPF_TCX_INGRESS));
	/* This Linux sample uses a u32 at NET_IP_ALIGN + 0. Both native
	 * targets support unaligned packet accesses. */
	CHECK(!bpf_program__set_flags(x, BPF_F_ANY_ALIGNMENT));
	CHECK(!bpf_program__set_flags(t, BPF_F_ANY_ALIGNMENT));
	CHECK(!bpf_object__load(obj));
	int xdp = bpf_program__fd(x), tc = bpf_program__fd(t);
	CHECK(!execution_mode(xdp, BPF_PROG_TYPE_XDP, jit));
	CHECK(!execution_mode(tc, BPF_PROG_TYPE_SCHED_CLS, jit));
	int link = bpf_link_create(tc, index0, BPF_TCX_INGRESS, NULL);
	CHECK(link >= 0);
	for (int mark = 41; mark <= 42; mark++) {
		if (mark == 42)
			CHECK(!attach(index0, xdp, XDP_FLAGS_DRV_MODE, -1));
		struct bpf_insn filter[] = {
			INSN(BPF_LDX | BPF_W | BPF_MEM, 0, 1, __builtin_offsetof(struct __sk_buff, mark), 0),
			INSN(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1, mark),
			INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
			EXIT_INSN,
		};
		int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, filter, COUNT(filter));
		rx = listener(index0);
		CHECK(fd >= 0 && rx >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, jit));
		CHECK(!setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd)));
		CHECK(!inject(1, 64, 0, mark) && !receive(rx, mark, 0, mark));
		close(rx);
		close(fd);
	}
	CHECK(!attach(index0, -1, XDP_FLAGS_DRV_MODE, -1));
	close(link);
	bpf_object__close(obj);
	puts("T04 advanced01 TC mark 41 -> 42 OK");
	return 0;
}

int tutorial_lessons(int idx, int src, int jit)
{
	index0 = if_nametoindex("eth0");
	control = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	CHECK(control >= 0);
	for (unsigned i = 0; i < COUNT(lessons); i++)
		CHECK(!run_lesson(&lessons[i], idx, src, jit));
	CHECK(!metadata(jit));
	close(control);
	puts("T04 basic01-04 packet01-03 experiment01 OK");
	return 0;
}
