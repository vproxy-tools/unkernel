// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (C) 2026 unkernel contributors */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "network.h"

struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__uint(max_entries, 4);
	__type(key, int);
	__type(value, __u64);
} slots SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SOCKHASH);
	__uint(max_entries, 4);
	__type(key, __u64);
	__type(value, __u64);
} peers SEC(".maps");

int verdict, decisions, hashed, parses, skip;

SEC("sk_msg")
int message(struct sk_msg_md *ctx)
{
	__u64 key = 0x1122334400000001ULL;
	__sync_fetch_and_add(&decisions, 1);
	if (verdict != 2)
		return verdict;
	if (hashed)
		return bpf_msg_redirect_hash(ctx, &peers, &key, 0);
	return bpf_msg_redirect_map(ctx, &slots, 1, 0);
}

SEC("sk_skb/stream_parser")
int parser(struct __sk_buff *ctx)
{
	unsigned char size;

	__sync_fetch_and_add(&parses, 1);
	/* strparser can reuse an skb with a consumed prefix. Track
	 * the bytes used by the preceding record on this one stream. */
	if (bpf_skb_load_bytes(ctx, skip, &size, 1))
		return 0;
	int used = skip + size + 1;
	skip = used >= ctx->len ? used - ctx->len : used;
	return size + 1;
}

static __always_inline int decide(struct __sk_buff *ctx)
{
	__u64 key = 0x1122334400000001ULL;
	__sync_fetch_and_add(&decisions, 1);
	if (verdict != 2)
		return verdict;
	if (hashed)
		return bpf_sk_redirect_hash(ctx, &peers, &key, 0);
	return bpf_sk_redirect_map(ctx, &slots, 1, 0);
}

SEC("sk_skb/stream_verdict")
int stream(struct __sk_buff *ctx)
{
	return decide(ctx);
}

SEC("sk_skb/verdict")
int skb(struct __sk_buff *ctx)
{
	return decide(ctx);
}

int unix_hits[5], deny_unix;
#define UNIX_HOOK(label, n) \
	SEC("cgroup/" #label "_unix") \
	int local_##label(struct bpf_sock_addr *ctx) \
	{ \
		__sync_fetch_and_add(&unix_hits[n], 1); \
		return (n) >= 2 || !deny_unix; \
	}
UNIX_HOOK(connect, 0)
UNIX_HOOK(sendmsg, 1)
UNIX_HOOK(recvmsg, 2)
UNIX_HOOK(getsockname, 3)
UNIX_HOOK(getpeername, 4)

int flows, hashes, hash_seen, during_hash;
SEC("flow_dissector")
int dissect(struct __sk_buff *ctx)
{
	struct bpf_flow_keys *f = ctx->flow_keys;
	unsigned char *p = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	unsigned off = f->nhoff;
	unsigned proto = bpf_ntohs(f->n_proto);

	if (off > 64)
		return BPF_FLOW_DISSECTOR_CONTINUE;
	p += off;
	if (proto == 0x8100) {
		if ((void *)(p + 4) > end)
			return BPF_DROP;
		proto = p[2] * 256 + p[3];
		p += 4;
		off += 4;
		f->nhoff = off;
		f->n_proto = bpf_htons(proto);
	}
	if (proto == 0x0800) {
		if ((void *)(p + 20) > end || p[0] != 0x45)
			return BPF_FLOW_DISSECTOR_CONTINUE;
		f->addr_proto = 0x0800;
		f->ip_proto = p[9];
		__builtin_memcpy(&f->ipv4_src, p + 12, 8);
		f->thoff = off + 20;
		if ((p[6] & 0x3f) || p[7]) {
			f->is_frag = 1;
			f->is_first_frag = !(p[6] & 0x1f) && !p[7];
			return BPF_OK;
		}
		p += 20;
	} else if (proto == 0x86dd) {
		if ((void *)(p + 40) > end)
			return BPF_DROP;
		f->addr_proto = 0x86dd;
		f->ip_proto = p[6];
		__builtin_memcpy(&f->ipv6_src, p + 8, 32);
		f->thoff = off + 40;
		p += 40;
	} else {
		return BPF_FLOW_DISSECTOR_CONTINUE;
	}
	if ((void *)(p + 4) > end)
		return BPF_DROP;
	__builtin_memcpy(&f->sport, p, 4);
	if (f->dport == bpf_htons(9002))
		__sync_fetch_and_add(&flows, 1);
	return BPF_OK;
}

SEC("tc/ingress")
int compute_hash(struct __sk_buff *ctx)
{
	int before = *(volatile int *)&flows;
	bpf_set_hash_invalid(ctx);
	hash_seen = bpf_get_hash_recalc(ctx);
	during_hash = *(volatile int *)&flows - before;
	__sync_fetch_and_add(&hashes, 1);
	return 0;
}

int order;
#define KIT(side, name, digit, action) \
	SEC("netkit/" side) \
	int name(struct __sk_buff *ctx) \
	{ \
		order = 10 * order + digit; \
		return action; \
	}
KIT("primary", p_next, 1, -1)
KIT("primary", p_pass, 2, 0)
KIT("primary", p_drop, 3, 2)
KIT("peer", q_next, 4, -1)
KIT("peer", q_pass, 5, 0)
KIT("peer", q_drop, 6, 2)

int route_in, route_out, route_xmit;
SEC("lwt_in")
int input_route(struct __sk_buff *ctx)
{
	__sync_fetch_and_add(&route_in, 1);
	return BPF_OK;
}

SEC("lwt_out")
int output_route(struct __sk_buff *ctx)
{
	__sync_fetch_and_add(&route_out, 1);
	return BPF_OK;
}

SEC("lwt_xmit")
int send_route(struct __sk_buff *ctx)
{
	unsigned char value = 'X';
	__sync_fetch_and_add(&route_xmit, 1);
	return bpf_skb_store_bytes(ctx, 28, &value, 1, 0) ? BPF_DROP : BPF_OK;
}

int segment_hits, last_segment, seg_error;
SEC("lwt_seg6local")
int segment(struct __sk_buff *ctx)
{
	unsigned char last, left;
	unsigned short tag = bpf_htons(0x7711);
	__sync_fetch_and_add(&segment_hits, 1);
	if (bpf_skb_load_bytes(ctx, 39, &last, 1) ||
	    bpf_skb_load_bytes(ctx, 43, &left, 1) || left)
		return BPF_DROP;
	last_segment = last;
	seg_error = bpf_lwt_seg6_store_bytes(ctx, 46, &tag, 2);
	return seg_error ? BPF_DROP : BPF_OK;
}

struct result xd, tc;
int target, action, redirected;

static __always_inline void lookup(void *ctx, int idx, struct result *r)
{
	struct bpf_fib_lookup f = {
		.family = 2, .ifindex = idx, .l4_protocol = 17, .tot_len = 82,
		.ipv4_src = bpf_htonl(0x0a000001), .ipv4_dst = bpf_htonl(0x0a000002),
	};
	r->fib = bpf_fib_lookup(ctx, &f, sizeof(f), 0);
	r->dev = f.ifindex;
	r->mac = f.dmac[5];
	f.ifindex = idx;
	f.ipv4_dst = bpf_htonl(0xc0000201);
	r->missing = bpf_fib_lookup(ctx, &f, sizeof(f), 0);
	__u32 size = 0;
	r->mtu = bpf_check_mtu(ctx, 0, &size, 0, 0);
	r->limit = size;
	size++;
	r->large = bpf_check_mtu(ctx, 0, &size, 0, 0);

	struct bpf_sock_tuple t = {};
	t.ipv4.saddr = bpf_htonl(0x0a000001);
	t.ipv4.daddr = bpf_htonl(0x0a000002);
	t.ipv4.sport = bpf_htons(9001);
	t.ipv4.dport = bpf_htons(9002);
	struct bpf_sock *sk = bpf_sk_lookup_tcp(ctx, &t, sizeof(t.ipv4), BPF_F_CURRENT_NETNS, 0);
	if (sk) {
		r->tcp = sk->src_port;
		bpf_sk_release(sk);
	}
	sk = bpf_sk_lookup_udp(ctx, &t, sizeof(t.ipv4), BPF_F_CURRENT_NETNS, 0);
	if (sk) {
		r->udp = sk->src_port;
		bpf_sk_release(sk);
	}
	t.ipv4.dport = bpf_htons(9003);
	sk = bpf_sk_lookup_tcp(ctx, &t, sizeof(t.ipv4), BPF_F_CURRENT_NETNS, 0);
	if (sk)
		bpf_sk_release(sk);
	else
		r->miss++;
	sk = bpf_sk_lookup_udp(ctx, &t, sizeof(t.ipv4), BPF_F_CURRENT_NETNS, 0);
	if (sk)
		bpf_sk_release(sk);
	else
		r->miss++;
}

SEC("xdp")
int xdp_lookup(struct xdp_md *ctx)
{
	lookup(ctx, ctx->ingress_ifindex, &xd);
	return XDP_PASS;
}

SEC("tc/ingress")
int tc_lookup(struct __sk_buff *ctx)
{
	lookup(ctx, ctx->ifindex, &tc);
	__u16 ttl = bpf_htons(0x3f11), port = bpf_htons(9003);
	if (bpf_l3_csum_replace(ctx, 24, bpf_htons(0x4011), ttl, 2) ||
	    bpf_l4_csum_replace(ctx, 40, bpf_htons(9002), port, 2) ||
	    bpf_skb_store_bytes(ctx, 22, &ttl, 2, 0) ||
	    bpf_skb_store_bytes(ctx, 36, &port, 2, 0))
		return 2;
	struct bpf_redir_neigh nh = {
		.nh_family = 2, .ipv4_nh = action ? bpf_htonl(0x0a000003) : bpf_htonl(0x0a000002),
	};
	redirected = action == 2 ? bpf_redirect_peer(target, 0) :
		     bpf_redirect_neigh(target, &nh, sizeof(nh), 0);
	return redirected;
}

char LICENSE[] SEC("license") = "GPL";
