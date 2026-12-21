/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include <errno.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define KW_MARKER "host_syscall0"

static int kw_marker(int nl, int create)
{
	struct {
		struct nlmsghdr h;
		struct ifinfomsg link;
		struct rtattr name;
		char label[RTA_ALIGN(sizeof(KW_MARKER))];
		struct rtattr info, kind;
		char type[RTA_ALIGN(sizeof("dummy"))];
	} req = {
		.h = {
			.nlmsg_len = create ? sizeof(req) : NLMSG_LENGTH(sizeof(struct ifinfomsg)) +
				RTA_SPACE(sizeof(KW_MARKER)),
			.nlmsg_type = create ? RTM_NEWLINK : RTM_DELLINK,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (create ? NLM_F_CREATE | NLM_F_EXCL : 0),
			.nlmsg_seq = create ? 1 : 2,
		},
		.name = {.rta_type = IFLA_IFNAME, .rta_len = RTA_LENGTH(sizeof(KW_MARKER))},
		.label = KW_MARKER,
		.info = {.rta_type = IFLA_LINKINFO, .rta_len = RTA_LENGTH(RTA_SPACE(sizeof("dummy")))},
		.kind = {.rta_type = IFLA_INFO_KIND, .rta_len = RTA_LENGTH(sizeof("dummy"))},
		.type = "dummy",
	};
	struct {
		struct nlmsghdr h;
		struct nlmsgerr err;
		char extra[256];
	} ack;
	if (send(nl, &req, req.h.nlmsg_len, 0) != req.h.nlmsg_len)
		return -1;
	ssize_t n = recv(nl, &ack, sizeof(ack), 0);
	if (n < 0)
		return -1;
	if (n < (ssize_t)NLMSG_LENGTH(sizeof(ack.err)) || ack.h.nlmsg_type != NLMSG_ERROR ||
	    ack.h.nlmsg_seq != req.h.nlmsg_seq) {
		errno = EPROTO;
		return -1;
	}
	if (ack.err.error) {
		errno = -ack.err.error;
		return -1;
	}
	return 0;
}

static int kw_new_hostnet(void)
{
	struct ifreq lo = {.ifr_name = "lo"};
	if (unshare(CLONE_NEWNET))
		return -1;
	int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (nl < 0)
		return -1;
	lo.ifr_flags = IFF_UP;
	int failed = ioctl(nl, SIOCSIFFLAGS, &lo) || kw_marker(nl, 1) || kw_marker(nl, 0);
	int saved = errno;
	close(nl);
	errno = saved;
	return failed ? -1 : 0;
}
