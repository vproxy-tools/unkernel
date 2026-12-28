// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "kwxdp.h"
#include "kwinsn.h"
#include <sys/mount.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter/xt_bpf.h>
#include <linux/lwtunnel.h>
#include <linux/seg6_local.h>
#include <netinet/tcp.h>
#include <bpf/bpf.h>
#include "network.h"
#include "network.skel.h"

static int jit;
static struct network *obj;
static struct network__bss *state;

static int program(struct bpf_program *p)
{
	int fd = bpf_program__fd(p);
	CHECK(fd >= 0 && !execution_mode(fd, bpf_program__type(p), jit));
	return fd;
}

static int readable(int fd, int timeout)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	int n = poll(&p, 1, timeout);
	return n < 0 ? -1 : n && (p.revents & POLLIN);
}

static int stream_pair(int *a, int *b)
{
	int server = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(addr);
	int on = 1;
	CHECK(server >= 0 && !bind(server, (void *)&addr, len) && !listen(server, 1));
	*a = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(*a >= 0 && !getsockname(server, (void *)&addr, &len));
	CHECK(!connect(*a, (void *)&addr, len));
	*b = accept(server, NULL, NULL);
	CHECK(*b >= 0 && !setsockopt(*a, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)));
	CHECK(!setsockopt(*b, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)));
	close(server);
	return 0;
}

static int bytes(int fd, const char *data, int len)
{
	char buf[64];
	for (int n = 0; n < len; ) {
		if (readable(fd, 1500) != 1) {
			printf("N02 timeout %d/%d parses=%d decisions=%d\n", n,len,state->parses,state->decisions);
			return -1;
		}
		int size = recv(fd, buf+n, len-n, MSG_DONTWAIT);
		CHECK(size > 0);
		n += size;
	}
	CHECK(!memcmp(data, buf, len));
	return 0;
}

static int join_map(int map, uint64_t key, int fd)
{
	uint64_t val = fd;
	return bpf_map_update_elem(map, &key, &val, BPF_ANY);
}

static int pressure(int map, uint64_t key)
{
	int a, b, size = 4096, sent = 0, got = 0;
	unsigned char buf[512];
	uint64_t cookie;
	CHECK(!stream_pair(&a, &b));
	CHECK(!setsockopt(a, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
	CHECK(!setsockopt(b, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)));
	CHECK(!join_map(map, key, a));
	while (sent < 1024*1024) {
		for (unsigned i = 0; i < sizeof(buf); i++)
			buf[i] = (sent + i) % 251;
		int n = send(a, buf, sizeof(buf), MSG_DONTWAIT | MSG_NOSIGNAL);
		if (n < 0 && errno == EAGAIN)
			break;
		CHECK(n > 0);
		sent += n;
	}
	CHECK(sent > 0 && sent < 1024*1024);
	while (got < sent) {
		CHECK(readable(b, 2000) == 1);
		int n = recv(b, buf, sizeof(buf), MSG_DONTWAIT);
		CHECK(n > 0);
		for (int i = 0; i < n; i++)
			CHECK(buf[i] == (got + i) % 251);
		got += n;
	}
	CHECK(send(a, "end", 3, MSG_NOSIGNAL) == 3 && !bytes(b, "end", 3));
	close(b);
	close(a);
	for (int i = 0; !bpf_map_lookup_elem(map, &key, &cookie); i++) {
		CHECK(i < 100);
		usleep(10000);
	}
	CHECK(errno == ENOENT);
	printf("N01 pressure=%d EAGAIN ordered recovery and close OK\n", sent);
	return 0;
}

static int socket_maps(int hash, int mode)
{
	int map = bpf_map__fd(hash ? obj->maps.peers : obj->maps.slots);
	int send_path = mode == 0;
	int hook = send_path ? BPF_SK_MSG_VERDICT : mode == 1 ? BPF_SK_SKB_STREAM_VERDICT : BPF_SK_SKB_VERDICT;
	int fd = program(send_path ? obj->progs.message : mode == 1 ? obj->progs.stream : obj->progs.skb);
	uint64_t k = hash ? 0x1122334400000000ULL : 0, next = k+1, cookie;
	int a, b, c, d;
	state->decisions = state->parses = 0;
	state->hashed = hash;
	state->verdict = SK_PASS;
	CHECK(fd >= 0 && !bpf_prog_attach(fd, map, hook, 0));
	if (mode == 1) {
		int parser = program(obj->progs.parser);
		CHECK(parser >= 0 && !bpf_prog_attach(parser, map, BPF_SK_SKB_STREAM_PARSER, 0));
		CHECK(bpf_prog_attach(bpf_program__fd(obj->progs.skb), map, BPF_SK_SKB_VERDICT, 0) < 0);
	}
	if (send_path) {
		CHECK(!pressure(map, k));
		state->decisions = 0;
	}
	CHECK(!stream_pair(&a, &b) && !stream_pair(&c, &d));
	CHECK(!join_map(map, k, send_path ? a : b) && !join_map(map, next, c));
	CHECK(!bpf_map_lookup_elem(map, &k, &cookie) && cookie);
	if (mode == 1) {
		CHECK(send(a, "\3a", 2, 0) == 2 && !readable(b, 50) && state->decisions == 0);
		CHECK(send(a, "bc\2de", 5, 0) == 5 && !bytes(b, "\3abc\2de", 7));
		CHECK(state->decisions == 2 && state->parses >= 2);
	} else {
		CHECK(send(a, "\3abc", 4, 0) == 4 && !bytes(b, "\3abc", 4) && state->decisions == 1);
	}
	int n = state->decisions;
	/* TCP caches an SK_MSG rejection on the sending psock. Isolate
	 * that connection and replace the map slot before redirect. */
	int x = a, y = b;
	if (send_path) {
		CHECK(!stream_pair(&x, &y) && !join_map(map, k, x));
	}
	state->verdict = SK_DROP;
	int ret = send(x, "\2xy", 3, MSG_NOSIGNAL);
	CHECK(send_path ? ret < 0 && errno == EACCES : ret == 3);
	CHECK(!readable(y, 50) && state->decisions == n+1);
	if (send_path) {
		CHECK(!join_map(map, k, a));
		close(x);
		close(y);
	}
	state->verdict = 2;
	CHECK(send(a, "\3def", 4, 0) == 4 && !bytes(d, "\3def", 4));
	CHECK(state->decisions == n+2 && !readable(b, 10));
	CHECK(!bpf_map_delete_elem(map, &next));
	ret = send(a, "\2gh", 3, MSG_NOSIGNAL);
	CHECK(send_path ? ret < 0 && errno == EACCES : ret == 3);
	CHECK(!readable(d, 40) && !readable(b, 10) && state->decisions == n+3);
	CHECK(!bpf_map_delete_elem(map, &k));
	if (mode == 1)
		CHECK(!bpf_prog_detach2(bpf_program__fd(obj->progs.parser), map, BPF_SK_SKB_STREAM_PARSER));
	CHECK(!bpf_prog_detach2(fd, map, hook));
	CHECK(send(a, "raw", 3, 0) == 3 && !bytes(b, "raw", 3) && state->decisions == n+3);
	close(a);
	close(b);
	close(c);
	close(d);
	printf("N0%d map=%s hook=%d decisions=%d parser=%d PASS\n", send_path ? 1 : 2,
	       hash ? "hash" : "array", hook, state->decisions, state->parses);
	return 0;
}

static int move_group(const char *path)
{
	int fd = open(path, O_WRONLY);
	CHECK(fd >= 0 && write(fd, "0", 1) == 1);
	return close(fd);
}

static int local_exchange(int abstract, int filtered)
{
	struct sockaddr_un server = { .sun_family = AF_UNIX, .sun_path = "/run/server" };
	struct sockaddr_un client = { .sun_family = AF_UNIX, .sun_path = "/run/client" };
	socklen_t n = offsetof(struct sockaddr_un, sun_path) + sizeof("/run/server");
	struct sockaddr_un actual;
	int a = socket(AF_UNIX, SOCK_DGRAM, 0), b = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(a >= 0 && b >= 0);
	if (abstract) {
		client.sun_path[0] = server.sun_path[0] = 0;
		n--;
	}
	CHECK(!bind(a, (void *)&server, n) && !bind(b, (void *)&client, n));
	state->deny_unix = 1;
	if (filtered) {
		CHECK(connect(b, (void *)&server, n) < 0 && errno == EPERM);
		CHECK(sendto(b, "x", 1, 0, (void *)&server, n) < 0 && errno == EPERM);
		CHECK(!readable(a, 0));
		state->deny_unix = 0;
	}
	CHECK(!connect(b, (void *)&server, n));
	CHECK(sendto(b, "y", 1, 0, (void *)&server, n) == 1);
	socklen_t len = sizeof(actual);
	char c;
	CHECK(recvfrom(a, &c, 1, 0, (void *)&actual, &len) == 1 && c == 'y');
	CHECK(len == n && !memcmp(&actual, &client, n));
	len = sizeof(actual);
	CHECK(!getsockname(b, (void *)&actual, &len) && len == n && !memcmp(&actual, &client, n));
	len = sizeof(actual);
	CHECK(!getpeername(b, (void *)&actual, &len) && len == n && !memcmp(&actual, &server, n));
	close(a);
	close(b);
	if (!abstract)
		CHECK(!unlink(server.sun_path) && !unlink(client.sun_path));
	return 0;
}

static int local_hooks(void)
{
	struct bpf_program *progs[] = {
		obj->progs.local_connect, obj->progs.local_sendmsg, obj->progs.local_recvmsg,
		obj->progs.local_getsockname, obj->progs.local_getpeername,
	};
	CHECK(!mkdir("/run/groups", 0700) && !mount("none", "/run/groups", "cgroup2", 0, NULL));
	CHECK(!mkdir("/run/groups/one", 0700));
	int group = open("/run/groups/one", O_RDONLY | O_DIRECTORY), links[5];
	for (int i = 0; i < 5; i++) {
		int fd = program(progs[i]);
		CHECK(fd >= 0);
		links[i] = bpf_link_create(fd, group, bpf_program__expected_attach_type(progs[i]), NULL);
		CHECK(links[i] >= 0);
	}
	CHECK(!move_group("/run/groups/one/cgroup.procs"));
	CHECK(!local_exchange(0, 1) && !local_exchange(1, 1));
	CHECK(!move_group("/run/groups/cgroup.procs"));
	CHECK(!local_exchange(0, 0) && !local_exchange(1, 0));
	for (int i = 0; i < 5; i++) {
		printf("N04 hook=%d hits=%d\n", i, state->unix_hits[i]);
		CHECK(state->unix_hits[i] == (i < 2 ? 4 : 2));
		close(links[i]);
	}
	close(group);
	CHECK(!rmdir("/run/groups/one") && !umount("/run/groups") && !rmdir("/run/groups"));
	return 0;
}

static int socket_filter(int ret)
{
	struct bpf_insn code[] = { MOV(0,ret), EXIT_INSN };
	int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, code, COUNT(code));
	CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, jit));
	return fd;
}

static int tunnel(int tap)
{
	struct ifreq ifr = { .ifr_flags = IFF_NO_PI | IFF_MULTI_QUEUE | (tap ? IFF_TAP : IFF_TUN) };
	strcpy(ifr.ifr_name, tap ? "kwtap" : "kwtun");
	struct pollfd p[2] = {};
	for (int i = 0; i < 2; i++) {
		p[i].fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
		p[i].events = POLLIN;
		CHECK(p[i].fd >= 0 && !ioctl(p[i].fd, TUNSETIFF, &ifr));
	}
	int idx = if_nametoindex(ifr.ifr_name);
	CHECK(idx > 0 && !up(idx, 1));
	int bad = bpf_program__fd(obj->progs.message);
	CHECK(ioctl(p[0].fd, TUNSETFILTEREBPF, &bad) < 0);
	CHECK(ioctl(p[0].fd, TUNSETSTEERINGEBPF, &bad) < 0);
	unsigned char frame[64] = {2,0,0,0,0,1,2,0,0,0,0,2,8,0,0x45,0,0,50};
	unsigned char data[128];
	int lengths[] = { 64, 32, 0, 64 };
	for (int i = 0; i < 4; i++) {
		int filter = i == 3 ? -1 : socket_filter(lengths[i]);
		int queue = i == 3 ? -1 : socket_filter(i & 1);
		CHECK(i == 3 || (filter >= 0 && queue >= 0));
		CHECK(!ioctl(p[0].fd, TUNSETSTEERINGEBPF, &queue));
		CHECK(!ioctl(p[0].fd, TUNSETFILTEREBPF, &filter));
		if (i != 3) {
			close(queue);
			close(filter);
		}
		if (!tap)
			frame[0] = 0x45;
		CHECK(!transmit(idx, frame, sizeof(frame)));
		CHECK(poll(p, 2, lengths[i] ? 1000 : 60) == !!lengths[i]);
		if (!lengths[i])
			continue;
		int target = p[1].revents & POLLIN ? 1 : 0;
		CHECK(i == 3 || target == (i & 1));
		CHECK(read(p[target].fd, data, sizeof(data)) == lengths[i]);
		CHECK(!memcmp(frame, data, lengths[i]));
	}
	close(p[0].fd);
	close(p[1].fd);
	printf("N05 %s pass/trim/drop queues 0/1 and detach OK\n", ifr.ifr_name);
	return 0;
}

static void datagram(unsigned char *p, int six, int vlan)
{
	memset(p, 0, 96);
	p[0] = p[6] = 2;
	p[5] = 1;
	p[11] = 2;
	if (vlan) {
		p[12] = 0x81;
		p[15] = 7;
		p += 4;
	}
	p[12] = six ? 0x86 : 8;
	p[13] = six ? 0xdd : 0;
	p += 14;
	if (six) {
		p[0] = 0x60;
		p[5] = 42;
		p[6] = IPPROTO_UDP;
		p[7] = 64;
		p[8] = p[24] = 0xfd;
		p[23] = 1;
		p[39] = 2;
		p += 40;
	} else {
		p[0] = 0x45;
		p[3] = vlan ? 78 : 82;
		p[8] = 64;
		p[9] = IPPROTO_UDP;
		p[12] = p[16] = 10;
		p[15] = 1;
		p[19] = 2;
		p += 20;
	}
	p[0] = p[2] = 0x23;
	p[1] = 0x29;
	p[3] = 0x2a;
	p[5] = six ? 42 : vlan ? 58 : 62;
}

/* The first end opens without carrier. Its TX queue can still be
 * using noop until linkwatch handles the peer's carrier-on event.
 * Wait for the reported transition before sending a single test frame.
 */
static int link_ready(int idx)
{
	for (int i = 0; i < 200; i++) {
		struct request q = link_request(RTM_GETLINK, idx), reply;
		CHECK(!netlink(&q, &reply));
		int len = IFLA_PAYLOAD(&reply.hdr);
		struct rtattr *a;
		for (a = IFLA_RTA(&reply.link); RTA_OK(a, len); a = RTA_NEXT(a, len))
			if (a->rta_type == IFLA_OPERSTATE && *(unsigned char *)RTA_DATA(a) == IF_OPER_UP)
				return 0;
		usleep(10000);
	}
	printf("link %d did not come up\n", idx);
	return -1;
}

static int flow_check(void)
{
	int prog = program(obj->progs.dissect), hash = program(obj->progs.compute_hash);
	unsigned char pkt[96];
	CHECK(prog >= 0 && hash >= 0);
	for (int i = 0; i < 6; i++) {
		int six = i == 1, vlan = i == 2;
		datagram(pkt, six, vlan);
		if (i == 3)
			pkt[20] = 0x20;
		if (i == 4)
			pkt[21] = 1;
		if (i == 5)
			pkt[12] = 0x88;
		struct bpf_flow_keys f = {};
		LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = pkt, .data_size_in = sizeof(pkt),
			    .data_out = &f, .data_size_out = sizeof(f));
		CHECK(!bpf_prog_test_run_opts(prog, &t) && t.data_size_out == sizeof(f));
		if (i == 5) {
			CHECK(t.retval == BPF_FLOW_DISSECTOR_CONTINUE);
			continue;
		}
		CHECK(t.retval == BPF_OK && f.ip_proto == IPPROTO_UDP);
		CHECK(f.nhoff == (vlan ? 18 : 14) && f.thoff == f.nhoff + (six ? 40 : 20));
		CHECK(f.addr_proto == (six ? ETH_P_IPV6 : ETH_P_IP));
		CHECK(!memcmp(&f.ipv4_src, pkt + f.nhoff + (six ? 8 : 12), six ? 32 : 8));
		if (i >= 3)
			CHECK(f.is_frag && f.is_first_frag == (i == 3) && !f.sport && !f.dport);
		else
			CHECK(!f.is_frag && ntohs(f.sport) == 9001 && ntohs(f.dport) == 9002);
	}
	int root = open("/proc/self/ns/net", O_RDONLY);
	CHECK(root >= 0 && !unshare(CLONE_NEWNET));
	int child = open("/proc/self/ns/net", O_RDONLY);
	CHECK(child >= 0 && !setns(root, CLONE_NEWNET));
	int link = bpf_link_create(prog, child, BPF_FLOW_DISSECTOR, NULL);
	CHECK(link >= 0 && bpf_link_create(prog, root, BPF_FLOW_DISSECTOR, NULL) == -EEXIST);
	close(link);
	link = bpf_link_create(prog, root, BPF_FLOW_DISSECTOR, NULL);
	CHECK(link >= 0 && bpf_link_create(prog, child, BPF_FLOW_DISSECTOR, NULL) == -EEXIST);
	int a, b;
	CHECK(!named_pair(&a, &b, "flow0", "flow1"));
	CHECK(!link_ready(a) && !link_ready(b));
	int tc = bpf_link_create(hash, a, BPF_TCX_INGRESS, NULL);
	CHECK(tc >= 0);
	datagram(pkt, 0, 0);
	state->flows = 0;
	int before_detach = 0;
	for (int round = 1; round <= 2; round++) {
		state->hash_seen = 0;
		CHECK(!transmit(b, pkt, sizeof(pkt)));
		for (int i = 0; i < 100 && state->hashes < round; i++)
			usleep(1000);
		printf("N03 round=%d hashes=%d value=%x flows=%d\n", round, state->hashes, state->hash_seen, state->flows);
		CHECK(state->hashes == round && state->hash_seen && state->during_hash == (round == 1));
		if (round == 1) {
			/* A multiqueue veth may also dissect on transmit. */
			before_detach = state->flows;
			CHECK(before_detach > 0);
			close(link);
		} else {
			CHECK(state->flows == before_detach);
		}
	}
	close(tc);
	close(child);
	close(root);
	puts("N03 IPv4/6 UDP VLAN fragments fallback hash attach/conflict/detach OK");
	return 0;
}

static int packet_listener(int idx, int protocol)
{
	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_ifindex = idx,
				    .sll_protocol = htons(protocol) };
	int fd = socket(AF_PACKET, SOCK_RAW, 0);
	CHECK(fd >= 0 && !bind(fd, (void *)&addr, sizeof(addr)));
	return fd;
}

static int kit_frame(int from, int to, int digits, int pass)
{
	unsigned char data[96], got[128];
	datagram(data, 0, 0);
	int fd = packet_listener(to, ETH_P_ALL);
	state->order = 0;
	struct sockaddr_ll dst = { .sll_family = AF_PACKET, .sll_ifindex = from, .sll_protocol = htons(ETH_P_IP) };
	CHECK(fd >= 0);
	int sent = sendto(control, data, sizeof(data), 0, (void *)&dst, sizeof(dst));
	CHECK(pass ? sent == 96 : sent == -1 && errno == ENOBUFS);
	CHECK(readable(fd, pass ? 1000 : 50) == pass);
	if (pass)
		CHECK(recv(fd, got, sizeof(got), 0) == 96 && !memcmp(data+14, got+14, 82));
	CHECK(state->order == digits);
	close(fd);
	return 0;
}

static int netkit(unsigned mode)
{
	struct request q = link_request(RTM_NEWLINK, 0);
	q.hdr.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
	add(&q, IFLA_IFNAME, "nk0", 4);
	struct rtattr *link = add(&q, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
	add(&q, IFLA_INFO_KIND, "netkit", 7);
	struct rtattr *data = add(&q, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
	add(&q, IFLA_NETKIT_MODE, &mode, sizeof(mode));
	struct ifinfomsg ifi = {};
	struct rtattr *peer = add(&q, IFLA_NETKIT_PEER_INFO | NLA_F_NESTED, &ifi, sizeof(ifi));
	add(&q, IFLA_IFNAME, "nk1", 4);
	char *end = (char *)&q + q.hdr.nlmsg_len;
	link->rta_len = end - (char *)link;
	data->rta_len = end - (char *)data;
	peer->rta_len = end - (char *)peer;
	CHECK(!netlink(&q, NULL));
	int a = if_nametoindex("nk0"), b = if_nametoindex("nk1");
	CHECK(a > 0 && b > 0 && !up(a, 1) && !up(b, 1));
	CHECK(!link_ready(a) && !link_ready(b));
	struct bpf_program *p[] = { obj->progs.p_next, obj->progs.p_pass, obj->progs.p_drop,
				    obj->progs.q_next, obj->progs.q_pass, obj->progs.q_drop };
	int keep[2];
	for (int i = 0; i < 2; i++) {
		int first = program(p[3*i]), second = program(p[3*i+1]), drop = program(p[3*i+2]);
		int hook = i ? BPF_NETKIT_PEER : BPF_NETKIT_PRIMARY;
		int src = i ? b : a, dst = i ? a : b;
		CHECK(first >= 0 && second >= 0 && drop >= 0);
		CHECK(bpf_link_create(first, b, hook, NULL) < 0);
		keep[i] = bpf_link_create(first, a, hook, NULL);
		int tail = bpf_link_create(second, a, hook, NULL);
		CHECK(keep[i] >= 0 && tail >= 0);
		CHECK(!kit_frame(src, dst, i ? 45 : 12, 1));
		CHECK(!bpf_link_update(tail, drop, NULL));
		CHECK(!kit_frame(src, dst, i ? 46 : 13, 0));
		CHECK(!kit_frame(dst, src, i ? 1 : 0, 1));
		close(tail);
		CHECK(!kit_frame(src, dst, i ? 4 : 1, 1));
	}
	q = link_request(RTM_DELLINK, a);
	CHECK(!netlink(&q, NULL) && !if_nametoindex("nk0") && !if_nametoindex("nk1"));
	for (int i = 0; i < 2; i++) {
		CHECK(bpf_link_update(keep[i], bpf_program__fd(p[3*i+1]), NULL) < 0);
		close(keep[i]);
	}
	printf("N08 netkit mode=%u order, replace, detach and device deletion OK\n", mode);
	return 0;
}

/* Replace just the fresh guest's filter table, returning the exact
 * counters from the previous generation, including its fallthroughs. */
static int table(int ctl, int fd, const char *path, struct xt_counters *old)
{
	union { uint64_t align; unsigned char buf[4096]; } storage = {};
	struct ipt_replace *r = (void *)storage.buf;
	int install = fd >= 0 || path;
	strcpy(r->name, "filter");
	r->num_counters = install ? 4 : 5;
	r->counters = old;
	for (int hook = NF_INET_LOCAL_IN; hook <= NF_INET_LOCAL_OUT; hook++) {
		r->valid_hooks |= 1u << hook;
		r->hook_entry[hook] = r->size;
		int rule = install && hook == NF_INET_LOCAL_OUT;
		do {
			struct ipt_entry *e = (void *)((char *)r->entries + r->size);
			e->target_offset = sizeof(*e);
			if (rule) {
				e->ip.proto = IPPROTO_UDP;
				struct xt_entry_match *m = (void *)e->elems;
				strcpy(m->u.user.name, "bpf");
				m->u.user.revision = 1;
				struct xt_bpf_info_v1 *info = (void *)m->data;
				m->u.match_size = XT_ALIGN(sizeof(*m) + sizeof(*info));
				e->target_offset += m->u.match_size;
				info->mode = path ? XT_BPF_MODE_PATH_PINNED : XT_BPF_MODE_FD_ELF;
				info->fd = fd;
				if (path)
					strcpy(info->path, path);
			} else {
				r->underflow[hook] = r->size;
			}
			struct xt_standard_target *t = (void *)((char *)e + e->target_offset);
			t->target.u.target_size = XT_ALIGN(sizeof(*t));
			t->verdict = -(rule ? NF_DROP : NF_ACCEPT) - 1;
			e->next_offset = e->target_offset + t->target.u.target_size;
			r->size += e->next_offset;
			r->num_entries++;
		} while (rule--);
	}
	struct ipt_entry *e = (void *)((char *)r->entries + r->size);
	e->target_offset = sizeof(*e);
	struct xt_error_target *t = (void *)e->elems;
	t->target.u.target_size = XT_ALIGN(sizeof(*t));
	strcpy(t->target.u.user.name, XT_ERROR_TARGET);
	strcpy(t->errorname, XT_ERROR_TARGET);
	e->next_offset = sizeof(*e) + t->target.u.target_size;
	r->size += e->next_offset;
	r->num_entries++;
	return setsockopt(ctl, SOL_IP, IPT_SO_SET_REPLACE, r, sizeof(*r) + r->size);
}

static int released(unsigned id)
{
	for (int n = 0; ; n++) {
		int fd = bpf_prog_get_fd_by_id(id);
		if (fd < 0)
			break;
		close(fd);
		CHECK(n < 100);
		usleep(10000);
	}
	CHECK(errno == ENOENT);
	return 0;
}

static int xt_filter(void)
{
	int ctl = socket(AF_INET, SOCK_DGRAM, 0);
	struct xt_counters old[5] = {};
	const char *pin = "/sys/fs/bpf/xt";
	CHECK(ctl >= 0 && table(ctl, bpf_program__fd(obj->progs.message), NULL, old) < 0);
	CHECK(table(ctl, -1, pin, old) < 0);
	struct bpf_insn code[] = {
		LD(1,1,offsetof(struct __sk_buff,len)), MOV(0,1), JEQ(1,29,1), MOV(0,0), EXIT_INSN,
	};
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(addr);
	int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(a >= 0 && b >= 0 && !bind(b, (void *)&addr, len));
	CHECK(!getsockname(b, (void *)&addr, &len) && !connect(a, (void *)&addr, len));
	for (int i = 0; i < 2; i++) {
		int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, code, COUNT(code));
		CHECK(fd >= 0 && !execution_mode(fd, BPF_PROG_TYPE_SOCKET_FILTER, jit));
		struct bpf_prog_info info = {};
		unsigned size = sizeof(info);
		CHECK(!bpf_obj_get_info_by_fd(fd, &info, &size));
		if (i)
			CHECK(!bpf_obj_pin(fd, pin));
		CHECK(!table(ctl, i ? -1 : fd, i ? pin : NULL, old));
		close(fd);
		if (i)
			CHECK(!unlink(pin));
		CHECK(send(a, "x", 1, 0) < 0 && errno == EPERM && !readable(b, 10));
		CHECK(send(a, "ok", 2, 0) == 2 && !bytes(b, "ok", 2));
		CHECK(!table(ctl, -1, NULL, old));
		CHECK(old[2].pcnt == 1 && old[2].bcnt == 29);
		CHECK(old[3].pcnt == 1 && old[3].bcnt == 30);
		CHECK(send(a, "z", 1, 0) == 1 && !bytes(b, "z", 1));
		CHECK(!released(info.id));
		printf("N09 xt_bpf %s DROP=1/29 ACCEPT=1/30 release OK\n", i ? "path" : "fd");
	}
	close(a);
	close(b);
	close(ctl);
	return 0;
}

static void nest_end(struct request *r, struct rtattr *a)
{
	a->rta_len = (char *)r + r->hdr.nlmsg_len - (char *)a;
}

static struct request route_request(int create, int six, int local, int dev, const void *dst)
{
	struct request r = {
		.hdr = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)),
			 .nlmsg_type = create ? RTM_NEWROUTE : RTM_DELROUTE,
			 .nlmsg_flags = create ? NLM_F_EXCL | NLM_F_CREATE : 0 },
		.route = { .rtm_family = six ? AF_INET6 : AF_INET, .rtm_dst_len = six ? 128 : 32,
			   .rtm_table = local ? RT_TABLE_LOCAL : RT_TABLE_MAIN,
			   .rtm_protocol = RTPROT_STATIC, .rtm_scope = local ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE,
			   .rtm_type = local ? RTN_LOCAL : RTN_UNICAST },
	};
	add(&r, RTA_DST, dst, six ? 16 : 4);
	add(&r, RTA_OIF, &dev, sizeof(dev));
	return r;
}

static int lwt(void)
{
	int lo = if_nametoindex("lo");
	uint32_t dst = htonl(0x7f000009);
	struct request r = route_request(1, 0, 1, lo, &dst);
	unsigned short kind = LWTUNNEL_ENCAP_BPF;
	add(&r, RTA_ENCAP_TYPE, &kind, sizeof(kind));
	struct rtattr *encap = add(&r, RTA_ENCAP | NLA_F_NESTED, NULL, 0);
	struct bpf_program *progs[] = { obj->progs.input_route, obj->progs.output_route, obj->progs.send_route };
	struct bpf_prog_info info[COUNT(progs)] = {};
	for (unsigned i = 0; i < COUNT(progs); i++) {
		int fd = program(progs[i]);
		CHECK(fd >= 0);
		unsigned size = sizeof(info[i]);
		CHECK(!bpf_obj_get_info_by_fd(fd, &info[i], &size));
		struct rtattr *p = add(&r, (i+1) | NLA_F_NESTED, NULL, 0);
		add(&r, LWT_BPF_PROG_FD, &fd, sizeof(fd));
		add(&r, LWT_BPF_PROG_NAME, "test", 5);
		nest_end(&r, p);
	}
	nest_end(&r, encap);
	CHECK(!netlink(&r, NULL));
	for (unsigned i = 0; i < COUNT(progs); i++)
		bpf_program__unload(progs[i]);
	int rxfd = socket(AF_INET, SOCK_DGRAM, 0), on = 1;
	struct sockaddr_in addr = { .sin_family = AF_INET };
	socklen_t len = sizeof(addr);
	CHECK(rxfd >= 0 && !bind(rxfd, (void *)&addr, len) && !getsockname(rxfd, (void *)&addr, &len));
	for (int i = 0; i < 3; i++) {
		int tx = socket(AF_INET, SOCK_DGRAM, 0);
		CHECK(tx >= 0 && !setsockopt(tx, SOL_SOCKET, SO_NO_CHECK, &on, sizeof(on)));
		addr.sin_addr.s_addr = i == 1 ? htonl(INADDR_LOOPBACK) : dst;
		if (i == 2) {
			r = route_request(0, 0, 1, lo, &dst);
			CHECK(!netlink(&r, NULL));
		}
		CHECK(sendto(tx, "abc", 3, 0, (void *)&addr, len) == 3);
		close(tx);
		printf("N06 round=%d in=%d out=%d xmit=%d\n", i, state->route_in, state->route_out, state->route_xmit);
		CHECK(!bytes(rxfd, i ? "abc" : "Xbc", 3));
		CHECK(state->route_in == 1 && state->route_out == 1 && state->route_xmit == 1);
	}
	close(rxfd);
	for (unsigned i = 0; i < COUNT(progs); i++)
		CHECK(!released(info[i].id));
	puts("N06 route references released");
	return 0;
}

static int ipcmd(char **argv)
{
	int status;
	pid_t c = fork();
	CHECK(c >= 0);
	if (!c) {
		execv("/tutorial/ip", argv);
		_exit(127);
	}
	CHECK(waitpid(c, &status, 0) == c && !status);
	return 0;
}
#define IP(...) CHECK(!ipcmd((char *[]){ "ip", __VA_ARGS__, NULL }))

static int knob(const char *path, int v)
{
	int fd = open(path, O_WRONLY);
	CHECK(fd >= 0 && write(fd, v ? "1" : "0", 1) == 1);
	close(fd);
	return 0;
}

static int segments(void)
{
	int in, src, out, dst;
	CHECK(!named_pair(&in, &src, "sg0", "sg1") && !named_pair(&out, &dst, "sg2", "sg3"));
	IP("link", "set", "dev", "sg0", "address", "02:00:00:00:07:01");
	IP("link", "set", "dev", "sg3", "address", "02:00:00:00:07:03");
	CHECK(!knob("/proc/sys/net/ipv6/conf/sg0/disable_ipv6", 0));
	CHECK(!knob("/proc/sys/net/ipv6/conf/sg2/disable_ipv6", 0));
	CHECK(!knob("/proc/sys/net/ipv6/conf/sg0/seg6_enabled", 1));
	CHECK(!knob("/proc/sys/net/ipv6/conf/all/forwarding", 1));
	IP("-6", "addr", "add", "fd07:1::1/64", "dev", "sg0", "nodad");
	IP("-6", "addr", "add", "fd07:2::1/64", "dev", "sg2", "nodad");
	IP("-6", "neigh", "add", "fd07:2::2", "lladdr", "02:00:00:00:07:03", "nud", "permanent", "dev", "sg2");
	CHECK(!link_ready(src) && !link_ready(out));
	unsigned char pkt[94] = {2,0,0,0,7,1, 2,0,0,0,7,4, 0x86,0xdd, 0x60,0,0,0,0,40,43,64};
	unsigned char *v6 = pkt + 14, *srh = v6 + 40;
	inet_pton(AF_INET6, "fd07:1::2", v6+8);
	inet_pton(AF_INET6, "fd07::a", v6+24);
	srh[0] = IPPROTO_NONE;
	srh[1] = 4;
	srh[2] = 4;
	srh[3] = srh[4] = 1;
	inet_pton(AF_INET6, "fd07:2::2", srh+8);
	memcpy(srh+24, v6+24, 16);
	int prog = program(obj->progs.segment);
	CHECK(prog >= 0);
	struct request r = route_request(1, 1, 0, out, v6+24);
	unsigned short kind = LWTUNNEL_ENCAP_SEG6_LOCAL;
	unsigned action = SEG6_LOCAL_ACTION_END_BPF;
	add(&r, RTA_ENCAP_TYPE, &kind, sizeof(kind));
	struct rtattr *encap = add(&r, RTA_ENCAP | NLA_F_NESTED, NULL, 0);
	add(&r, SEG6_LOCAL_ACTION, &action, sizeof(action));
	struct rtattr *p = add(&r, SEG6_LOCAL_BPF | NLA_F_NESTED, NULL, 0);
	add(&r, SEG6_LOCAL_BPF_PROG, &prog, sizeof(prog));
	add(&r, SEG6_LOCAL_BPF_PROG_NAME, "sr", 3);
	nest_end(&r, p);
	nest_end(&r, encap);
	CHECK(!netlink(&r, NULL));
	int fd = packet_listener(dst, ETH_P_ALL);
	CHECK(fd >= 0);
	for (int round = 0; round < 3; round++) {
		srh[3] = round != 1;
		if (round == 2) {
			r = route_request(0, 1, 0, out, v6+24);
			CHECK(!netlink(&r, NULL));
		}
		CHECK(!transmit(src, pkt, sizeof(pkt)));
		unsigned char reply[2048];
		int found = 0;
		while (readable(fd, round || found ? 80 : 500) == 1) {
			int n = recv(fd, reply, sizeof(reply), 0);
			CHECK(n > 0);
			if (n != 94 || reply[20] != 43)
				continue;
			CHECK(!memcmp(reply, "\2\0\0\0\7\3", 6) && !memcmp(reply+38, srh+8, 16));
			CHECK(reply[21] == 63 && reply[57] == 0 && reply[60] == 0x77 && reply[61] == 0x11);
			CHECK(!memcmp(reply+62, srh+8, 32));
			found++;
		}
		printf("N07 round=%d hits=%d last=%d tag_ret=%d received=%d\n",
		       round, state->segment_hits, state->last_segment, state->seg_error, found);
		CHECK(state->segment_hits == 1 && state->last_segment == 2 && !state->seg_error);
		CHECK(found == !round);
	}
	close(fd);
	CHECK(!knob("/proc/sys/net/ipv6/conf/all/forwarding", 0));
	IP("link", "del", "sg0");
	IP("link", "del", "sg2");
	return 0;
}

/* All datagrams in this fixture have even lengths. */
static uint16_t checksum(unsigned char *p, int len, unsigned total)
{
	for (int i = 0; i < len; i += 2)
		total += p[i] * 256u + p[i+1];
	while (total >> 16)
		total = (total & 0xffff) + (total >> 16);
	return htons(~total);
}

static void checksums(unsigned char *p)
{
	uint16_t sum;
	memset(p+24, 0, 2);
	memset(p+40, 0, 2);
	sum = checksum(p+14, 20, 0);
	memcpy(p+24, &sum, 2);
	sum = checksum(p+26, 8+62, IPPROTO_UDP + 62);
	memcpy(p+40, &sum, 2);
}

static int lookup_result(struct result *r, int out, int mtu)
{
	printf("N10 fib=%d dev=%d mac=%d no_route=%d mtu=%d/%d/%d tcp=%d udp=%d miss=%d\n",
	       r->fib, r->dev, r->mac, r->missing, r->mtu, r->limit, r->large, r->tcp, r->udp, r->miss);
	CHECK(!r->fib && r->dev == out && r->mac == 10 && r->missing == BPF_FIB_LKUP_RET_NOT_FWDED);
	CHECK(!r->mtu && r->limit == mtu && r->large == BPF_MTU_CHK_RET_FRAG_NEEDED);
	CHECK(r->tcp == 9002 && r->udp == 9002 && r->miss == 2);
	return 0;
}

static int cross_netns(int idx, int *keep)
{
	int root = open("/proc/self/ns/net", O_RDONLY);
	CHECK(root >= 0 && !unshare(CLONE_NEWNET));
	int child = open("/proc/self/ns/net", O_RDONLY);
	CHECK(child >= 0 && !setns(root, CLONE_NEWNET));
	struct request r = link_request(RTM_SETLINK, idx);
	add(&r, IFLA_NET_NS_FD, &child, sizeof(child));
	CHECK(!netlink(&r, NULL) && !setns(child, CLONE_NEWNET));
	idx = if_nametoindex("nh1");
	CHECK(idx > 0 && !up(idx, 1));
	CHECK(!link_ready(idx));
	/* The new netns has its own IPv6 defaults. Only the redirected
	 * IPv4 frame belongs to this check, not neighbour discovery. */
	int fd = packet_listener(idx, ETH_P_IP);
	CHECK(fd >= 0 && !setns(root, CLONE_NEWNET));
	*keep = child;
	close(root);
	return fd;
}

static int helpers(void)
{
	int out, dst, child = -1;
	index0 = if_nametoindex("eth0");
	CHECK(index0 > 0 && !named_pair(&out, &dst, "nh0", "nh1"));
	IP("link", "set", "dev", "nh1", "address", "02:00:00:00:00:0a");
	IP("addr", "add", "10.0.0.254/24", "dev", "nh0");
	IP("neigh", "add", "10.0.0.2", "lladdr", "02:00:00:00:00:0a", "nud", "permanent", "dev", "nh0");
	CHECK(!knob("/proc/sys/net/ipv4/conf/eth0/forwarding", 1));
	struct request q = link_request(RTM_GETLINK, index0), reply;
	CHECK(!netlink(&q, &reply));
	int len = IFLA_PAYLOAD(&reply.hdr), mtu = 0;
	struct rtattr *attr;
	for (attr = IFLA_RTA(&reply.link); RTA_OK(attr, len); attr = RTA_NEXT(attr, len))
		if (attr->rta_type == IFLA_MTU)
			memcpy(&mtu, RTA_DATA(attr), sizeof(mtu));
	int a = socket(AF_INET, SOCK_STREAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(9002) };
	CHECK(a >= 0 && b >= 0 && mtu > 0);
	CHECK(!bind(a, (void *)&addr, sizeof(addr)) && !listen(a, 1) && !bind(b, (void *)&addr, sizeof(addr)));
	int xdp = program(obj->progs.xdp_lookup), tc = program(obj->progs.tc_lookup);
	CHECK(xdp >= 0 && tc >= 0 && !attach(index0, xdp, XDP_FLAGS_DRV_MODE, -1));
	int link = bpf_link_create(tc, index0, BPF_TCX_INGRESS, NULL);
	CHECK(link >= 0);
	state->target = out;
	for (int i = 0; i < 3; i++) {
		int fd = i == 2 ? cross_netns(dst, &child) : packet_listener(dst, ETH_P_ALL);
		CHECK(fd >= 0);
		unsigned char frame[22+96] = { 2,0,0,0,0,2, 2,0,0,0,0,1, 0x88,0xb5, 1,0,96,4 };
		unsigned char *p = frame + 22, got[2048];
		datagram(p, 0, 0);
		p[42] = i+1;
		checksums(p);
		state->action = i;
		state->redirected = 0;
		memset(&state->xd, 0, sizeof(state->xd));
		memset(&state->tc, 0, sizeof(state->tc));
		CHECK(!link_ready(out) && !transmit(index0, frame, sizeof(frame)));
		p[22]--;
		p[37]++;
		checksums(p);
		int ready = readable(fd, 1500);
		printf("N10 round=%d ready=%d redirect=%d\n", i, ready, state->redirected);
		CHECK(!lookup_result(&state->xd, out, mtu));
		CHECK(!lookup_result(&state->tc, out, mtu));
		CHECK(ready == 1 && state->redirected == 7);
		int n = recv(fd, got, sizeof(got), 0);
		if (i == 1) {
			CHECK(n >= 42 && got[12] == 8 && got[13] == 6 && !memcmp(got+38, "\12\0\0\3", 4));
			CHECK(!readable(fd, 50));
			IP("neigh", "del", "10.0.0.3", "dev", "nh0");
		} else {
			CHECK(n == 96 && !memcmp(got+12, p+12, 84));
			CHECK(i == 2 || !memcmp(got, "\2\0\0\0\0\12", 6));
		}
		close(fd);
	}
	close(link);
	CHECK(!attach(index0, -1, XDP_FLAGS_DRV_MODE, -1));
	CHECK(!knob("/proc/sys/net/ipv4/conf/eth0/forwarding", 0));
	close(a);
	close(b);
	IP("link", "del", "nh0");
	close(child);
	puts("N10 kwnet XDP/TC lookup, checksums, neighbour and peer OK");
	return 0;
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	jit = argc > 1 && !strcmp(argv[1], "jit");
	obj = network__open_and_load();
	CHECK(obj);
	state = obj->bss;
	rx = -1;
	for (int hash = 0; hash < 2; hash++)
		for (int mode = 0; mode < 3; mode++)
			CHECK(!socket_maps(hash, mode));
	CHECK(!local_hooks());
	control = socket(AF_PACKET, SOCK_RAW, 0);
	CHECK(control >= 0 && !tunnel(0) && !tunnel(1));
	CHECK(!flow_check());
	CHECK(!netkit(NETKIT_L2) && !netkit(NETKIT_L3));
	CHECK(!xt_filter());
	CHECK(!lwt());
	CHECK(!segments());
	CHECK(!helpers());
	close(control);
	network__destroy(obj);
	puts("PASS network extensions");
	return 0;
}
