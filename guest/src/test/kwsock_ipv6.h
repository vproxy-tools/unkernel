/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <arpa/inet.h>
#include <stdint.h>

static int ipv6_only(int fd, int only)
{
	int value = -1;
	socklen_t len = sizeof(value);

	CHECK(fd >= 0 && option(fd, SO_DOMAIN) == AF_INET6);
	CHECK(!getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &value, &len));
	CHECK(len == sizeof(value) && value == 0);
	CHECK(!setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only)));
	value = -1;
	CHECK(!getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &value, &len));
	CHECK(len == sizeof(value) && value == only);
	return 0;
}

/* A zero port requests the ephemeral port for the opposite endpoint's checks. */
static int ipv6_name(int fd, int peer, struct sockaddr_in6 *want)
{
	struct sockaddr_in6 addr;
	socklen_t len = sizeof(addr);

	if (peer)
		CHECK(!getpeername(fd, (void *)&addr, &len));
	else
		CHECK(!getsockname(fd, (void *)&addr, &len));
	CHECK(len == sizeof(addr) && addr.sin6_family == AF_INET6 && !addr.sin6_scope_id);
	CHECK(IN6_ARE_ADDR_EQUAL(&addr.sin6_addr, &want->sin6_addr));
	CHECK(addr.sin6_port && (!want->sin6_port || addr.sin6_port == want->sin6_port));
	want->sin6_port = addr.sin6_port;
	return 0;
}

enum ipv6_client { NATIVE6, NATIVE4, MAPPED4 };

static int ipv6_stream(int listener, in_port_t port, enum ipv6_client kind)
{
	struct sockaddr_in6 dst = {.sin6_family = AF_INET6, .sin6_port = port, .sin6_addr = in6addr_loopback};
	if (kind != NATIVE6)
		CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &dst.sin6_addr) == 1);
	struct sockaddr_in6 src = {.sin6_family = AF_INET6, .sin6_addr = dst.sin6_addr};
	int family = kind == NATIVE4 ? AF_INET : AF_INET6;
	int client = socket(family, SOCK_STREAM, IPPROTO_TCP);
	CHECK(client >= 0 && option(client, SO_DOMAIN) == family);
	if (kind == NATIVE4) {
		struct sockaddr_in v4 = {
			.sin_family = AF_INET, .sin_port = port, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
		};
		socklen_t len = sizeof(v4);
		CHECK(!connect(client, (void *)&v4, len));
		CHECK(!getsockname(client, (void *)&v4, &len) && len == sizeof(v4));
		CHECK(v4.sin_family == AF_INET && v4.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
		CHECK(v4.sin_port);
		src.sin6_port = v4.sin_port;
	} else {
		CHECK(!connect(client, (void *)&dst, sizeof(dst)));
		CHECK(!ipv6_name(client, 0, &src) && !ipv6_name(client, 1, &dst));
	}

	/* accept4 must report the full IPv6 size, copying only family and port. */
	struct sockaddr_in6 short_addr, expected;
	socklen_t len = 4;
	memset(&short_addr, 0xa5, sizeof(short_addr));
	memset(&expected, 0xa5, sizeof(expected));
	memcpy(&expected, &src, len);
	int child = accept4(listener, (void *)&short_addr, &len, SOCK_CLOEXEC);
	CHECK(child >= 0 && len == sizeof(src) && !memcmp(&short_addr, &expected, sizeof(expected)));
	CHECK(option(child, SO_DOMAIN) == AF_INET6 && option(child, SO_PROTOCOL) == IPPROTO_TCP);
	CHECK(!ipv6_name(child, 0, &dst) && !ipv6_name(child, 1, &src));
	char data;
	CHECK(write(client, "6", 1) == 1 && read(child, &data, 1) == 1 && data == '6');
	CHECK(write(child, "!", 1) == 1 && read(client, &data, 1) == 1 && data == '!');
	CHECK(!close(child) && !close(client));
	return 0;
}

static int ipv6_datagrams(void)
{
	struct sockaddr_in6 dst = {.sin6_family = AF_INET6};
	int rx = socket(AF_INET6, SOCK_DGRAM, 0);
	CHECK(!ipv6_only(rx, 1));
	CHECK(!udp_options(rx, IPPROTO_IPV6));
	CHECK(!bind(rx, (void *)&dst, sizeof(dst)) && !ipv6_name(rx, 0, &dst));
	/* A v6-only wildcard leaves the same IPv4 port free. */
	struct sockaddr_in v4 = {
		.sin_family = AF_INET, .sin_port = dst.sin6_port, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	int other = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(!server_bind(other, &v4));

	struct sockaddr_in6 src = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
	int tx = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
	CHECK(tx >= 0 && option(tx, SO_DOMAIN) == AF_INET6);
	CHECK(bind(tx, (void *)&src, sizeof(v4)) == -1 && errno == EINVAL);
	src.sin6_scope_id = 1;
	CHECK(bind(tx, (void *)&src, sizeof(src)) == -1 && errno == EINVAL);
	struct sockaddr_in6 link = {.sin6_family = AF_INET6};
	CHECK(inet_pton(AF_INET6, "fe80::1", &link.sin6_addr) == 1);
	CHECK(bind(tx, (void *)&link, sizeof(link)) == -1 && errno == EINVAL);
	link.sin6_scope_id = UINT32_MAX;
	CHECK(bind(tx, (void *)&link, sizeof(link)) == -1 && errno == ENODEV);
	src.sin6_scope_id = 0;
	/* The RFC 2133 form ends just before sin6_scope_id. */
	CHECK(!bind(tx, (void *)&src, 24) && !ipv6_name(tx, 0, &src));
	dst.sin6_addr = in6addr_loopback;
	CHECK(sendto(tx, "x", 1, 0, (void *)&dst, sizeof(v4)) == -1 && errno == EINVAL);
	dst.sin6_scope_id = 1;
	CHECK(connect(tx, (void *)&dst, sizeof(dst)) == -1 && errno == EINVAL);
	dst.sin6_scope_id = 0;
	CHECK(!connect(tx, (void *)&dst, sizeof(dst)) && !ipv6_name(tx, 1, &dst));
	CHECK(!timeout_ms(tx, SO_RCVTIMEO, 3000) && !timeout_ms(rx, SO_RCVTIMEO, 3000));
	struct sockaddr_in6 from;
	socklen_t len = sizeof(from);
	char data[4];
	CHECK(send(tx, "udp", 3, 0) == 3);
	CHECK(recvfrom(rx, data, sizeof(data), 0, (void *)&from, &len) == 3 && !memcmp(data, "udp", 3));
	CHECK(len == sizeof(from) && from.sin6_family == AF_INET6 && !from.sin6_scope_id);
	CHECK(IN6_IS_ADDR_LOOPBACK(&from.sin6_addr) && from.sin6_port == src.sin6_port);
	CHECK(sendto(rx, "ok", 2, 0, (void *)&from, len) == 2);
	CHECK(recv(tx, data, sizeof(data), 0) == 2 && !memcmp(data, "ok", 2));
	CHECK(recv(other, data, sizeof(data), MSG_DONTWAIT) == -1 && errno == EAGAIN);
	CHECK(!close(tx) && !close(rx));

	/* A dual-stack receiver must expose the IPv4 source as an IPv6
	 * mapped address that can be passed straight back to sendto. */
	int dual = socket(AF_INET6, SOCK_DGRAM, 0);
	dst = (struct sockaddr_in6){.sin6_family = AF_INET6};
	CHECK(!ipv6_only(dual, 0) && !timeout_ms(dual, SO_RCVTIMEO, 3000));
	CHECK(!bind(dual, (void *)&dst, sizeof(dst)) && !ipv6_name(dual, 0, &dst));
	struct sockaddr_in to = v4;
	to.sin_port = dst.sin6_port;
	CHECK(!timeout_ms(other, SO_RCVTIMEO, 3000));
	CHECK(sendto(other, "4", 1, 0, (void *)&to, sizeof(to)) == 1);
	len = sizeof(from);
	CHECK(recvfrom(dual, data, sizeof(data), 0, (void *)&from, &len) == 1 && data[0] == '4');
	CHECK(len == sizeof(from) && from.sin6_family == AF_INET6 && !from.sin6_scope_id);
	CHECK(IN6_IS_ADDR_V4MAPPED(&from.sin6_addr) && from.sin6_port == v4.sin_port);
	CHECK(!memcmp(&from.sin6_addr.s6_addr[12], &v4.sin_addr, 4));
	CHECK(sendto(dual, "6", 1, 0, (void *)&from, len) == 1);
	CHECK(recv(other, data, sizeof(data), 0) == 1 && data[0] == '6');
	CHECK(!close(dual) && !close(other));
	return 0;
}

static int ipv6_probe(void)
{
	CHECK(!enter_hostnet());
	for (int dual = 0; dual <= 1; ++dual) {
		struct sockaddr_in6 addr = {.sin6_family = AF_INET6};
		if (!dual)
			addr.sin6_addr = in6addr_loopback;
		int listener = socket(AF_INET6, SOCK_STREAM, 0);
		CHECK(!ipv6_only(listener, !dual));
		CHECK(!bind(listener, (void *)&addr, sizeof(addr)) && !ipv6_name(listener, 0, &addr));
		CHECK(!listen(listener, 4));
		CHECK(!ipv6_stream(listener, addr.sin6_port, NATIVE6));
		if (dual) {
			CHECK(!ipv6_stream(listener, addr.sin6_port, NATIVE4));
			CHECK(!ipv6_stream(listener, addr.sin6_port, MAPPED4));
		}
		CHECK(!close(listener));
	}
	CHECK(!ipv6_datagrams() && !enter_guestnet());
	return 0;
}
