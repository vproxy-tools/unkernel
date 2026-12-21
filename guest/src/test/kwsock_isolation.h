/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static int isolation_udp(char stage)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in from;
	socklen_t len = sizeof(from);
	char data[] = {'u', 'd', 'p', stage}, reply[sizeof(data) + 1];
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	CHECK(!server_bind(fd, &addr) && !timeout_ms(fd, SO_RCVTIMEO, 3000));
	CHECK(sendto(fd, data, sizeof(data), 0, (void *)&addr, sizeof(addr)) == sizeof(data));
	CHECK(recvfrom(fd, reply, sizeof(reply), 0, (void *)&from, &len) == sizeof(data));
	CHECK(!memcmp(data, reply, sizeof(data)) && len == sizeof(from));
	CHECK(from.sin_family == AF_INET && from.sin_addr.s_addr == addr.sin_addr.s_addr);
	CHECK(from.sin_port == addr.sin_port && !close(fd));
	return 0;
}

static int isolation_probe(const char *name)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	char role, byte;
	unsigned port;

	CHECK(sscanf(name, "iso-%c-%5u%c", &role, &port, &byte) == 2);
	CHECK((role == 'a' || role == 'b') && port && port <= 65535);
	CHECK(!enter_hostnet());
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	addr.sin_port = htons(port);
	CHECK(fd >= 0 && !connect(fd, (void *)&addr, sizeof(addr)));

	int listener = socket(AF_INET, SOCK_STREAM, 0);
	addr.sin_port = 0;
	CHECK(!server_bind(listener, &addr));
	if (role == 'a')
		CHECK(listen(listener, 1) == -1 && errno == EOPNOTSUPP);
	else
		CHECK(!listen(listener, 1));
	CHECK(option(listener, SO_ACCEPTCONN) == (role == 'b') && !close(listener));

	if (role == 'a') {
		/* One TCP socket is already live. Keep the UDP sockets open
		 * for forced teardown and check that guest fds remain available. */
		for (int i = 1; i < SOCKET_POLICY_LIMIT; ++i)
			CHECK(socket(AF_INET, SOCK_DGRAM, 0) >= 0);
		CHECK(socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == EMFILE);
		int alias = dup(fd);
		CHECK(alias >= 0 && !close(alias));
	}

	CHECK(write(fd, &role, 1) == 1);
	CHECK(read(fd, &byte, 1) == 1 && byte == '1');
	if (role == 'a') {
		CHECK(write(fd, "A", 1) == 1);
		/* The host must stop this VM in the blocked read. */
		ssize_t rc = read(fd, &byte, 1);
		fprintf(stderr, "kwsock isolation A unexpected read %zd (errno %d)\n", rc, errno);
		return 1;
	}
	CHECK(!isolation_udp(byte) && write(fd, "B", 1) == 1);
	CHECK(read(fd, &byte, 1) == 1 && byte == '2');
	CHECK(!isolation_udp(byte) && write(fd, "C", 1) == 1);
	CHECK(read(fd, &byte, 1) == 1 && byte == '3');
	CHECK(!close(fd));
	return 0;
}
