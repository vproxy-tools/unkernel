/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
/* Appended only to test translation units by diagnostic.py. */
#ifdef TEST_SYNC
int fnat_test_sync(struct netns_ipvs *ipvs)
{
	struct {
		struct ip_vs_sync_mesg_v0 h;
		struct ip_vs_sync_conn_v0 c;
	} v0 = {
		.h = {.size = htons(sizeof(v0)), .nr_conns = 1},
		.c = {.protocol = IPPROTO_TCP, .cport = htons(43210),
		      .vport = htons(9000), .dport = htons(9001),
		      .caddr = htonl(0x0a000002), .vaddr = htonl(0x0a000064),
		      .daddr = htonl(0x0a010002), .flags = htons(IP_VS_CONN_F_FULLNAT),
		      .state = htons(IP_VS_TCP_S_ESTABLISHED)},
	};
	struct {
		struct ip_vs_sync_mesg h;
		struct ip_vs_sync_v4 c;
	} v1 = {
		.h = {.size = htons(sizeof(v1)), .nr_conns = 1, .version = SYNC_PROTO_VER},
		.c = {.protocol = IPPROTO_TCP, .cport = htons(43211),
		      .vport = v0.c.vport, .dport = v0.c.dport,
		      .caddr = v0.c.caddr, .vaddr = v0.c.vaddr, .daddr = v0.c.daddr,
		      .ver_size = htons(sizeof(v1.c)), .state = v0.c.state,
		      .flags = htonl(IP_VS_CONN_F_FULLNAT)},
	};
	struct ip_vs_conn outgoing = {.ipvs = ipvs, .flags = IP_VS_CONN_F_FULLNAT};
	int count = atomic_read(&ipvs->conn_count);

	ip_vs_process_message(ipvs, (u8 *)&v0, sizeof(v0));
	ip_vs_process_message(ipvs, (u8 *)&v1, sizeof(v1));
	if (ip_vs_sync_conn_needed(ipvs, &outgoing, 1) ||
	    atomic_read(&ipvs->conn_count) != count)
		return -EINVAL;
	/* A normal sync record remains importable on a separate service. */
	v1.c.flags = 0;
	v1.c.vport = htons(9090);
	v1.c.timeout = htonl(2);
	ip_vs_process_message(ipvs, (u8 *)&v1, sizeof(v1));
	return atomic_read(&ipvs->conn_count) == count + 1 ? 0 : -EINVAL;
}
#endif

#ifdef TEST_SKB
static int test_packet(bool tcp, bool reply, int summed)
{
	struct ip_vs_conn cp = {
		.protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP,
		.caddr.ip = htonl(0x0a000002), .cport = htons(44123),
		.vaddr.ip = htonl(0x0a000064), .vport = htons(9000),
		.daddr.ip = htonl(0x0a010002), .dport = htons(9001),
		.laddr = htonl(0x0a010020), .lport = htons(16384),
	};
	struct ip_vs_iphdr iph = {.len = sizeof(struct iphdr), .protocol = cp.protocol};
	unsigned int hlen = tcp ? sizeof(struct tcphdr) : sizeof(struct udphdr);
	unsigned int len = hlen + 64;
	struct sk_buff *skb, *copy;
	struct iphdr *ip;
	struct udphdr *ports;
	struct page *page;
	__sum16 *check;
	int ret = -ENOMEM;

	skb = alloc_skb(128, GFP_KERNEL);
	if (!skb)
		return ret;
	skb_reset_network_header(skb);
	ip = skb_put_zero(skb, sizeof(*ip));
	skb_set_transport_header(skb, sizeof(*ip));
	skb->protocol = htons(ETH_P_IP);
	ip->version = 4;
	ip->ihl = 5;
	ip->protocol = cp.protocol;
	ip->tot_len = htons(sizeof(*ip) + len);
	ip->saddr = reply ? cp.daddr.ip : cp.caddr.ip;
	ip->daddr = reply ? cp.laddr : cp.vaddr.ip;
	ip_send_check(ip);
	ports = skb_put_zero(skb, hlen);
	ports->source = reply ? cp.dport : cp.cport;
	ports->dest = reply ? cp.lport : cp.vport;
	if (tcp) {
		((struct tcphdr *)ports)->doff = 5;
		check = &((struct tcphdr *)ports)->check;
	} else {
		ports->len = htons(len);
		check = &ports->check;
	}
	page = alloc_page(GFP_KERNEL);
	if (!page)
		goto out;
	memset(page_address(page), 0xa5, 64);
	skb_add_rx_frag(skb, 0, page, 0, 64, PAGE_SIZE);
	skb->ip_summed = summed;
	if (summed == CHECKSUM_PARTIAL) {
		skb->csum_start = skb_transport_header(skb) - skb->head;
		skb->csum_offset = (u8 *)check - (u8 *)ports;
		*check = ~csum_tcpudp_magic(ip->saddr, ip->daddr, len, cp.protocol, 0);
	} else {
		*check = csum_tcpudp_magic(ip->saddr, ip->daddr, len, cp.protocol,
					   skb_checksum(skb, sizeof(*ip), len, 0));
		if (summed == CHECKSUM_COMPLETE)
			skb->csum = skb_checksum(skb, 0, skb->len, 0);
	}
	copy = skb_clone(skb, GFP_KERNEL);
	if (!copy)
		goto out;
	ret = -EINVAL;
	if (!ip_vs_fnat_rewrite(copy, &cp, &iph, reply) || !skb_is_nonlinear(copy))
		goto free;
	if (summed == CHECKSUM_PARTIAL && skb_checksum_help(copy))
		goto free;
	ip = ip_hdr(copy);
	ports = udp_hdr(copy);
	if (ip->saddr == ip_hdr(skb)->saddr || ip_fast_csum(ip, ip->ihl) ||
	    ip->saddr != (reply ? cp.vaddr.ip : cp.laddr) ||
	    ip->daddr != (reply ? cp.caddr.ip : cp.daddr.ip) ||
	    ports->source != (reply ? cp.vport : cp.lport) ||
	    ports->dest != (reply ? cp.cport : cp.dport) ||
	    csum_tcpudp_magic(ip->saddr, ip->daddr, len, cp.protocol,
			      skb_checksum(copy, sizeof(*ip), len, 0)))
		goto free;
	if (summed == CHECKSUM_COMPLETE &&
	    csum_fold(copy->csum) != csum_fold(skb_checksum(copy, 0, copy->len, 0)))
		goto free;
	ret = 0;
free:
	kfree_skb(copy);
out:
	kfree_skb(skb);
	return ret;
}

int fnat_test_packets(void)
{
	int n, ret;

	for (n = 0; n < 16; n++) {
		ret = test_packet(n & 8, n & 4, n & 3);
		if (ret) {
			pr_info("ipvs: failed synthetic packet %d\n", n);
			return ret;
		}
	}
	return 0;
}
#endif
