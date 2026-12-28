/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef KWROUTE_H
#define KWROUTE_H

#include <linux/if_link.h>
#include <linux/rtnetlink.h>

struct request {
	struct nlmsghdr hdr;
	union {
		struct ifinfomsg link;
		struct tcmsg tc;
		struct rtmsg route;
		struct ifaddrmsg addr;
	};
	unsigned char payload[8192];
};

static struct rtattr *add(struct request *q, int type, const void *data, unsigned len)
{
	struct rtattr *a = (void *)((char *)q + NLMSG_ALIGN(q->hdr.nlmsg_len));
	a->rta_type = type;
	a->rta_len = RTA_LENGTH(len);
	if (len)
		memcpy(RTA_DATA(a), data, len);
	q->hdr.nlmsg_len = (char *)a + RTA_ALIGN(a->rta_len) - (char *)q;
	return a;
}

static int netlink(struct request *q, struct request *reply)
{
	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	struct sockaddr_nl nl = { .nl_family = AF_NETLINK };
	unsigned char buf[16384];
	CHECK(fd >= 0);
	q->hdr.nlmsg_flags |= NLM_F_REQUEST | (reply ? 0 : NLM_F_ACK);
	CHECK(sendto(fd, q, q->hdr.nlmsg_len, 0, (void *)&nl, sizeof(nl)) == q->hdr.nlmsg_len);
	ssize_t n = recv(fd, buf, sizeof(buf), 0);
	close(fd);
	struct nlmsghdr *h = (void *)buf;
	CHECK(n > 0 && NLMSG_OK(h, n));
	if (h->nlmsg_type == NLMSG_ERROR) {
		struct nlmsgerr *e = NLMSG_DATA(h);
		errno = -e->error;
		return e->error ? -1 : 0;
	}
	CHECK(reply && h->nlmsg_type == RTM_NEWLINK && h->nlmsg_len <= sizeof(*reply));
	memcpy(reply, buf, h->nlmsg_len);
	return 0;
}

static struct request link_request(int op, int idx)
{
	return (struct request){
		.hdr = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), .nlmsg_type = op },
		.link = { .ifi_index = idx, .ifi_family = AF_UNSPEC },
	};
}

static int up(int idx, int on)
{
	struct request q = link_request(RTM_NEWLINK, idx);
	q.link.ifi_change = IFF_UP;
	q.link.ifi_flags = on ? IFF_UP : 0;
	return netlink(&q, NULL);
}

static int named_pair(int *a, int *b, const char *name, const char *peer_name)
{
	struct request q = link_request(RTM_NEWLINK, 0);
	q.hdr.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
	add(&q, IFLA_IFNAME, name, strlen(name) + 1);
	struct rtattr *link = add(&q, IFLA_LINKINFO, NULL, 0);
	add(&q, IFLA_INFO_KIND, "veth", 5);
	struct rtattr *data = add(&q, IFLA_INFO_DATA, NULL, 0);
	struct ifinfomsg peer = {};
	struct rtattr *pair = add(&q, 1, &peer, sizeof(peer)); /* VETH_INFO_PEER */
	add(&q, IFLA_IFNAME, peer_name, strlen(peer_name) + 1);
	char *end = (char *)&q + q.hdr.nlmsg_len;
	pair->rta_len = end - (char *)pair;
	data->rta_len = end - (char *)data;
	link->rta_len = end - (char *)link;
	CHECK(!netlink(&q, NULL));
	*a = if_nametoindex(name);
	*b = if_nametoindex(peer_name);
	CHECK(*a > 0 && *b > 0);
	CHECK(!up(*a, 1) && !up(*b, 1));
	return 0;
}

static int pair_create(int *a, int *b)
{
	return named_pair(a, b, "xp0", "xp1");
}

#endif
