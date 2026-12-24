/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/rtnetlink.h>
#include <net/if.h>

#define GUEST_IF "kwguest0"

/* Configure only this PID 1's guest stack. The dummy has no external peer. */
static int interfaces_setup(int guest, const struct sockaddr_in *addr)
{
	struct ifreq lo = {.ifr_name = "lo"}, dummy = {.ifr_name = GUEST_IF};
	CHECK(!ioctl(guest, SIOCGIFFLAGS, &lo));
	lo.ifr_flags |= IFF_UP;
	CHECK(!ioctl(guest, SIOCSIFFLAGS, &lo));

	struct {
		struct nlmsghdr h;
		struct ifinfomsg link;
		struct rtattr name;
		char label[RTA_ALIGN(sizeof(GUEST_IF))];
		struct rtattr info, kind;
		char type[RTA_ALIGN(sizeof("dummy"))];
	} req = {
		.h = {
			.nlmsg_len = sizeof(req), .nlmsg_type = RTM_NEWLINK,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
		},
		.link = {.ifi_flags = IFF_UP, .ifi_change = IFF_UP},
		.name = {.rta_type = IFLA_IFNAME, .rta_len = RTA_LENGTH(sizeof(GUEST_IF))},
		.label = GUEST_IF,
		.info = {.rta_type = IFLA_LINKINFO, .rta_len = RTA_LENGTH(RTA_SPACE(sizeof("dummy")))},
		.kind = {.rta_type = IFLA_INFO_KIND, .rta_len = RTA_LENGTH(sizeof("dummy"))},
		.type = "dummy",
	};
	struct {
		struct nlmsghdr h;
		struct nlmsgerr err;
		char extra[128];
	} ack;
	int nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	CHECK(nl >= 0 && send(nl, &req, sizeof(req), 0) == sizeof(req));
	CHECK(recv(nl, &ack, sizeof(ack), 0) >= (ssize_t)NLMSG_LENGTH(sizeof(ack.err)));
	CHECK(ack.h.nlmsg_type == NLMSG_ERROR && !ack.err.error);
	CHECK(!ioctl(guest, SIOCGIFINDEX, &dummy));
	/* Keep address configuration on guest rtnetlink in both namespaces.
	 * A marked namespace has no guest AF_INET control socket. */
	struct {
		struct nlmsghdr h;
		struct ifaddrmsg address;
		struct rtattr local;
		struct in_addr ip;
	} add = {
		.h = {
			.nlmsg_len = sizeof(add), .nlmsg_type = RTM_NEWADDR,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
		},
		.address = {.ifa_family = AF_INET, .ifa_prefixlen = 24, .ifa_index = dummy.ifr_ifindex},
		.local = {.rta_type = IFA_LOCAL, .rta_len = RTA_LENGTH(sizeof(add.ip))},
		.ip = addr->sin_addr,
	};
	CHECK(send(nl, &add, sizeof(add), 0) == sizeof(add));
	CHECK(recv(nl, &ack, sizeof(ack), 0) >= (ssize_t)NLMSG_LENGTH(sizeof(ack.err)));
	CHECK(ack.h.nlmsg_type == NLMSG_ERROR && !ack.err.error && !close(nl));
	return 0;
}

static int interfaces_match(const struct sockaddr *sa, const struct sockaddr_in *want)
{
	return sa && sa->sa_family == AF_INET &&
	       ((const struct sockaddr_in *)sa)->sin_addr.s_addr == want->sin_addr.s_addr;
}

/* musl's getifaddrs dumps both RTM_GETLINK and RTM_GETADDR on NETLINK_ROUTE. */
static int interfaces_view(int fd, const struct sockaddr_in *addr, const struct sockaddr_in *mask)
{
	struct ifaddrs *list;
	int loopback = 0, found = 0;
	CHECK(!getifaddrs(&list));
	for (struct ifaddrs *p = list; p; p = p->ifa_next) {
		if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP))
			continue;
		if (!strcmp(p->ifa_name, "lo") && (p->ifa_flags & IFF_LOOPBACK) &&
		    ((struct sockaddr_in *)p->ifa_addr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK))
			loopback = 1;
		if (!strcmp(p->ifa_name, GUEST_IF) && interfaces_match(p->ifa_addr, addr) &&
		    interfaces_match(p->ifa_netmask, mask))
			found = 1;
	}
	freeifaddrs(list);
	CHECK(loopback && found);

	struct ifreq req = {.ifr_name = GUEST_IF};
	CHECK(!ioctl(fd, SIOCGIFINDEX, &req) && req.ifr_ifindex > 0);
	memset(req.ifr_name, 0, IFNAMSIZ);
	CHECK(!ioctl(fd, SIOCGIFNAME, &req) && !strcmp(req.ifr_name, GUEST_IF));
	CHECK(!ioctl(fd, SIOCGIFFLAGS, &req) && (req.ifr_flags & IFF_UP));
	CHECK(!ioctl(fd, SIOCGIFADDR, &req) && interfaces_match(&req.ifr_addr, addr));
	CHECK(!ioctl(fd, SIOCGIFNETMASK, &req) && interfaces_match(&req.ifr_netmask, mask));
	CHECK(ioctl(fd, _IO(0x7f, 0xff), &req) == -1 && errno == ENOTTY);
	return 0;
}

static int interfaces_probe(int control_family)
{
	struct sockaddr_in addr = {.sin_family = AF_INET}, mask = {.sin_family = AF_INET};
	struct sockaddr_in loop = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	CHECK(inet_pton(AF_INET, "10.0.2.15", &addr.sin_addr) == 1);
	CHECK(inet_pton(AF_INET, "255.255.255.0", &mask.sin_addr) == 1);
	CHECK(!enter_guestnet());
	int local = socket(AF_INET, SOCK_DGRAM, 0);
	int guest = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(local >= 0 && guest >= 0 && !interfaces_setup(local, &addr));
	CHECK(!interfaces_view(local, &addr, &mask));
	CHECK(!bind(local, (void *)&addr, sizeof(addr)));

	CHECK(!enter_hostnet());
	int ctl = socket(control_family, SOCK_DGRAM, 0);
	CHECK(ctl >= 0 && !interfaces_setup(ctl, &addr) && !close(ctl));
	int denied = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(denied >= 0 && bind(denied, (void *)&addr, sizeof(addr)) == -1 && errno == EADDRNOTAVAIL);
	CHECK(!close(denied));
	int host = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(host >= 0 && !interfaces_view(host, &addr, &mask));

	/* Identical loopback tuples on two stacks. Send on each descriptor
	 * while the other stack is selected, then check both receive queues. */
	CHECK(!server_bind(host, &loop) && !server_bind(guest, &loop));
	CHECK(sendto(guest, "g", 1, 0, (void *)&loop, sizeof(loop)) == 1);
	char data[2];
	CHECK(recv(host, data, sizeof(data), MSG_DONTWAIT) == -1 && errno == EAGAIN);
	CHECK(!enter_guestnet());
	CHECK(sendto(host, "h", 1, 0, (void *)&loop, sizeof(loop)) == 1);
	CHECK(!timeout_ms(host, SO_RCVTIMEO, 3000) && !timeout_ms(guest, SO_RCVTIMEO, 3000));
	CHECK(recv(guest, data, sizeof(data), 0) == 1 && data[0] == 'g');
	CHECK(recv(host, data, sizeof(data), 0) == 1 && data[0] == 'h');
	CHECK(recv(guest, data, sizeof(data), MSG_DONTWAIT) == -1 && errno == EAGAIN);
	CHECK(!close(host) && !close(guest) && !close(local));
	return 0;
}

#undef GUEST_IF
