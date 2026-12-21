/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#ifndef IPV6_RECVERR_RFC4884
#define IPV6_RECVERR_RFC4884 31
#endif

static int udp_options(int fd, int level)
{
	int v6 = level == IPPROTO_IPV6;
	int report = v6 ? IPV6_RECVERR : IP_RECVERR;
	int detail = v6 ? IPV6_RECVERR_RFC4884 : IP_RECVERR_RFC4884;
	int one = 1, bad = 2;
	char byte = 1;

	int off = 0;
	if (getenv("KW_TEST_IOS_HOST")) {
		CHECK(option(fd, SO_BROADCAST) == -1 && errno == ENOPROTOOPT);
		CHECK(setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one)) == -1 && errno == ENOPROTOOPT);
		CHECK(setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &off, sizeof(off)) == -1 && errno == ENOPROTOOPT);
	} else {
		CHECK(option(fd, SO_BROADCAST) == 0);
		CHECK(setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &byte, 1) == -1 && errno == EINVAL);
		CHECK(!setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &bad, sizeof(bad)));
		CHECK(option(fd, SO_BROADCAST) == 1);
		CHECK(!setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &off, sizeof(off)));
		CHECK(option(fd, SO_BROADCAST) == 0);
	}

	/* Without segment metadata the provider must keep datagrams separate. */
	int gro = -1;
	socklen_t gro_len = sizeof(gro);
	CHECK(!setsockopt(fd, IPPROTO_UDP, 104 /* UDP_GRO */, &one, sizeof(one)));
	CHECK(!getsockopt(fd, IPPROTO_UDP, 104, &gro, &gro_len) && !gro && gro_len == sizeof(gro));
	CHECK(setsockopt(fd, level, report, NULL, sizeof(one)) == -1 && errno == EFAULT);
	CHECK(setsockopt(fd, level, detail, &bad, sizeof(bad)) == -1 && errno == EINVAL);
	if (v6)
		CHECK(setsockopt(fd, level, report, &byte, 1) == -1 && errno == EINVAL);
	else
		CHECK(!setsockopt(fd, level, report, &byte, 1));
	for (int i = 0; i < 2; ++i) {
		int name = i ? detail : report;
		int value = -1;
		socklen_t len = sizeof(value);

		CHECK(!setsockopt(fd, level, name, &one, sizeof(one)));
		CHECK(!getsockopt(fd, level, name, &value, &len) && len == sizeof(value) && !value);
		CHECK(!setsockopt(fd, level, name, &value, sizeof(value)));
	}
	CHECK(!setsockopt(fd, level, report, &one, sizeof(one)));
	CHECK(recv(fd, &byte, 1, MSG_ERRQUEUE | MSG_DONTWAIT) == -1 && errno == EAGAIN);
	return 0;
}

static int udp_peer_name(int fd, const struct sockaddr_in *peer)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);

	if (!peer) {
		CHECK(getpeername(fd, (void *)&addr, &len) == -1 && errno == ENOTCONN);
		return 0;
	}
	CHECK(!getpeername(fd, (void *)&addr, &len) && len == sizeof(addr));
	CHECK(addr.sin_family == AF_INET && addr.sin_port == peer->sin_port);
	CHECK(addr.sin_addr.s_addr == peer->sin_addr.s_addr);
	return 0;
}

static int udp_disconnect(int fd)
{
	struct sockaddr_in addr = {.sin_family = AF_UNSPEC, .sin_port = htons(1)};
	socklen_t len = sizeof(addr);

	CHECK(!connect(fd, (void *)&addr, sizeof(addr.sin_family)));
	CHECK(!udp_peer_name(fd, NULL));
	CHECK(!getsockname(fd, (void *)&addr, &len) && len == sizeof(addr));
	CHECK(addr.sin_family == AF_INET);
	CHECK(!addr.sin_addr.s_addr || addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
	printf("kwsock disconnected addr=%x port=%u\n", ntohl(addr.sin_addr.s_addr), ntohs(addr.sin_port));
	CHECK(send(fd, "x", 1, 0) == -1 && errno == EDESTADDRREQ);
	return 0;
}

static int udp_quiet(int fd, const struct sockaddr_in *closed)
{
	struct pollfd p = {.fd = fd, .events = POLLIN};
	char byte;

	CHECK(sendto(fd, "q", 1, 0, (void *)closed, sizeof(*closed)) == 1);
	int count = poll(&p, 1, 120);
	if (count)
		fprintf(stderr, "UDP quiet poll returned %d events %#x error %d\n",
			count, p.revents, option(fd, SO_ERROR));
	CHECK(!count);
	CHECK(!pending(fd, 0) && option(fd, SO_ERROR) == 0);
	CHECK(recv(fd, &byte, 1, MSG_PEEK) == -1 && errno == EAGAIN);
	return 0;
}

static int udp_refused(int fd, const struct sockaddr_in *closed, int isolated)
{
	struct pollfd p = {.fd = fd, .events = POLLIN};
	char byte;

	CHECK(!connect(fd, (void *)closed, sizeof(*closed)) && !udp_peer_name(fd, closed));
	for (int i = 0; i < 2; ++i) {
		CHECK(send(fd, "e", 1, 0) == 1);
		int ready = poll(&p, 1, isolated ? 500 : 3000);
		if (!ready && isolated)
			return 75; /* Only a missing ICMP response is retryable. */
		CHECK(ready == 1 && (p.revents & POLLERR));
		CHECK(!pending(fd, 0) && !pending(fd, 0));
		CHECK(poll(&p, 1, 0) == 1 && (p.revents & POLLERR));
		if (!i)
			CHECK(option(fd, SO_ERROR) == ECONNREFUSED);
		else
			CHECK(recv(fd, &byte, 1, MSG_PEEK) == -1 && errno == ECONNREFUSED);
		CHECK(recv(fd, &byte, 1, 0) == -1 && errno == EAGAIN);
		/* Darwin can suppress closely spaced loopback ICMP replies.
		 * Watch for a duplicate throughout the gap before the next send.
		 */
		CHECK(!poll(&p, 1, (i || isolated) ? 50 : 1200) && option(fd, SO_ERROR) == 0);
	}
	return 0;
}

static int udp_exchange(int fd, const struct sockaddr_in *peer, char id, int explicit)
{
	struct sockaddr_in local, src;
	socklen_t len = sizeof(local);
	char data[2];
	struct pollfd p = {.fd = fd, .events = POLLIN};

	int rc = explicit ? sendto(fd, &id, 1, 0, (void *)peer, sizeof(*peer)) : send(fd, &id, 1, 0);
	CHECK(rc == 1);
	CHECK(!getsockname(fd, (void *)&local, &len) && local.sin_port);
	CHECK(!barrier("datagram", ntohs(local.sin_port)));
	CHECK(poll(&p, 1, 3000) == 1 && p.revents == POLLIN);
	CHECK(!pending(fd, 2) && recv(fd, NULL, 0, MSG_TRUNC | MSG_PEEK) == 2);
	CHECK(!pending(fd, 2) && recvfrom(fd, data, sizeof(data), 0, (void *)&src, &len) == 2);
	CHECK(len == sizeof(src) && src.sin_port == peer->sin_port);
	CHECK(src.sin_family == AF_INET && src.sin_addr.s_addr == peer->sin_addr.s_addr);
	CHECK(data[0] == id && data[1] == '!' && !poll(&p, 1, 0));
	return 0;
}

/* The Windows runner gives the ICMP checks their own retry window. */
static int unreachable_probe(void)
{
	int fd, other, port;
	struct sockaddr_in closed = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};

	CHECK(!bound_udp(&fd, &port) && !bound_udp(&other, &port));
	closed.sin_port = htons(port);
	CHECK(!close(other) && !fcntl(fd, F_SETFL, O_NONBLOCK));
	int rc = udp_refused(fd, &closed, 1);
	if (!rc)
		CHECK(!udp_disconnect(fd) && !udp_quiet(fd, &closed));
	CHECK(!close(fd));
	return rc;
}

static int datagram_probe(int separate_icmp)
{
	int fd, port;
	unsigned first, other, unused, override;
	char reply[64];
	struct sockaddr_in peer = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in alt = peer, closed = peer;

	CHECK(!bound_udp(&fd, &port));
	CHECK(!fcntl(fd, F_SETFL, O_NONBLOCK));
	CHECK(!udp_options(fd, IPPROTO_IP));
	/* A destination on the first fragment suffices for the entire packet. */
	struct sockaddr_in self = peer;
	struct pollfd p = {.fd = fd, .events = POLLIN};
	self.sin_port = htons(port);
	CHECK(sendto(fd, "head", 4, MSG_MORE, (void *)&self, sizeof(self)) == 4);
	CHECK(!poll(&p, 1, 10));
	CHECK(send(fd, "tail", 4, 0) == 4);
	CHECK(poll(&p, 1, 3000) == 1 && recv(fd, reply, sizeof(reply), 0) == 8);
	CHECK(!memcmp(reply, "headtail", 8));
	printf("kwsock datagram-ports %d\n", port);
	fflush(stdout);
	CHECK(fgets(reply, sizeof(reply), stdin));
	CHECK(sscanf(reply, "%u %u %u %u", &first, &other, &unused, &override) == 4);
	peer.sin_port = htons(first);
	alt.sin_port = htons(other);
	closed.sin_port = htons(unused);
	CHECK(connect(fd, (void *)&peer, 1) == -1 && errno == EINVAL);
	CHECK(!udp_peer_name(fd, NULL) && !udp_quiet(fd, &closed));
	CHECK(!connect(fd, (void *)&peer, sizeof(peer)) && !udp_peer_name(fd, &peer));
	CHECK(!udp_exchange(fd, &peer, 'a', 0));
	CHECK(sendto(fd, "x", 1, 0, (void *)&alt, 2) == -1 && errno == EINVAL);
	int rc = sendto(fd, "b", 1, 0, (void *)&alt, sizeof(alt));
	if (override)
		CHECK(rc == 1);
	else
		CHECK(rc == -1 && (errno == EISCONN || errno == EOPNOTSUPP));
	CHECK(!udp_peer_name(fd, &peer) && !udp_exchange(fd, &peer, 'c', 0));
	CHECK(!udp_disconnect(fd));
	CHECK(!udp_quiet(fd, &closed) && !udp_exchange(fd, &alt, 'd', 1));
	if (!separate_icmp) {
		CHECK(!udp_refused(fd, &closed, 0));
		CHECK(!udp_disconnect(fd) && !udp_quiet(fd, &closed));
	}
	CHECK(!connect(fd, (void *)&alt, sizeof(alt)) && !udp_peer_name(fd, &alt));
	CHECK(!udp_exchange(fd, &alt, 'e', 0));
	CHECK(!close(fd));
	return 0;
}
