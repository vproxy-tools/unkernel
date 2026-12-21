/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static int server_bind(int fd, struct sockaddr_in *addr)
{
	socklen_t len = sizeof(*addr);
	unsigned short port = addr->sin_port;
	CHECK(fd >= 0 && option(fd, SO_ACCEPTCONN) == 0);
	CHECK(!bind(fd, (void *)addr, len));
	CHECK(!getsockname(fd, (void *)addr, &len) && len == sizeof(*addr));
	CHECK(addr->sin_family == AF_INET && addr->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
	CHECK(addr->sin_port && (!port || addr->sin_port == port));
	return 0;
}

static int server_child(int fd, int flags, const struct sockaddr_in *listener,
			const struct sockaddr_in *peer, unsigned id)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	CHECK(fd >= 0 && option(fd, SO_ACCEPTCONN) == 0 && option(fd, SO_TYPE) == SOCK_STREAM);
	CHECK((fcntl(fd, F_GETFL) & O_NONBLOCK) == (flags & SOCK_NONBLOCK));
	CHECK(fcntl(fd, F_GETFD) == (flags & SOCK_CLOEXEC ? FD_CLOEXEC : 0));
	CHECK(!getsockname(fd, (void *)&addr, &len) && len == sizeof(addr));
	CHECK(addr.sin_family == AF_INET && addr.sin_addr.s_addr == listener->sin_addr.s_addr);
	CHECK(addr.sin_port == listener->sin_port);
	CHECK(!getpeername(fd, (void *)&addr, &len) && len == sizeof(addr));
	CHECK(addr.sin_family == AF_INET && addr.sin_addr.s_addr == listener->sin_addr.s_addr);
	CHECK(peer->sin_family == AF_INET && peer->sin_addr.s_addr == addr.sin_addr.s_addr);
	CHECK(peer->sin_port == addr.sin_port && addr.sin_port);
	unsigned char data[4];
	for (int n = 0; n < 4;) {
		struct pollfd p = {.fd = fd, .events = POLLIN};
		CHECK(poll(&p, 1, 3000) == 1 && (p.revents & POLLIN));
		int got = recv(fd, data + n, 4 - n, 0);
		CHECK(got > 0);
		n += got;
	}
	CHECK(!memcmp(data, &addr.sin_port, 2) && data[2] == id && data[3] == 0x5a);
	data[3] ^= 0xff;
	CHECK(send(fd, data, sizeof(data), MSG_NOSIGNAL) == sizeof(data));
	CHECK(!close(fd));
	return 0;
}

static int accept_wait(int fd, struct sockaddr_in *addr, unsigned cpu)
{
	CHECK(!barrier("serving", ntohs(addr->sin_port)));
	pid_t sibling = fork();
	CHECK(sibling >= 0);
	if (!sibling) {
		/* The driver only acknowledges after observing ACCEPT/EAGAIN. */
		_exit(close(fd) || barrier("accept-task", cpu) || progress(-1, cpu));
	}
	struct sockaddr_in peer;
	socklen_t len = sizeof(peer);
	int flags = SOCK_NONBLOCK | SOCK_CLOEXEC, status;
	/* Child flags must not make this blocking listener nonblocking. */
	int child = accept4(fd, (void *)&peer, &len, flags);
	CHECK(child >= 0 && len == sizeof(peer));
	CHECK(waitpid(sibling, &status, 0) == sibling && !status);
	CHECK(!server_child(child, flags, addr, &peer, 0));
	CHECK(!(fcntl(fd, F_GETFL) & O_NONBLOCK));
	return 0;
}

static int server_queue(int fd, struct sockaddr_in *addr, unsigned cpu)
{
	struct sockaddr_in peer;
	socklen_t len = sizeof(peer);
	struct epoll_event ev;
	int ep = epoll_create1(0);
	CHECK(ep >= 0 && !epoll_interest(ep, EPOLL_CTL_ADD, fd, EPOLLIN));
	CHECK(!fcntl(fd, F_SETFL, O_NONBLOCK));
	CHECK(!barrier("queue", cpu));
	CHECK(epoll_wait(ep, &ev, 1, 3000) == 1 && ev.data.fd == fd && ev.events == EPOLLIN);
	CHECK(accept4(fd, NULL, NULL, 0x10000000) == -1 && errno == EINVAL);
	/* Level readiness persists for the second connection and must clear
	 * on the last success, without requiring an extra failed accept. */
	int child = accept(fd, (void *)&peer, &len);
	CHECK(child >= 0 && len == sizeof(peer));
	CHECK(epoll_wait(ep, &ev, 1, 0) == 1 && ev.events == EPOLLIN);
	CHECK(!server_child(child, 0, addr, &peer, 1));
	child = accept4(fd, (void *)&peer, &len, SOCK_CLOEXEC);
	CHECK(child >= 0 && len == sizeof(peer));
	CHECK(!epoll_wait(ep, &ev, 1, 0) && !select_readable(fd, 0));
	CHECK(!server_child(child, SOCK_CLOEXEC, addr, &peer, 2));
	CHECK(accept(fd, NULL, NULL) == -1 && errno == EAGAIN);

	int slot = dup(fd);
	CHECK(slot >= 0 && !close(slot));
	CHECK(!barrier("bad-address", cpu));
	CHECK(epoll_wait(ep, &ev, 1, 3000) == 1 && ev.events == EPOLLIN);
	CHECK(accept(fd, (void *)-1, &len) == -1 && errno == EFAULT);
	CHECK(!epoll_wait(ep, &ev, 1, 0) && option(fd, SO_ACCEPTCONN) == 1);
	CHECK(!barrier("recovered", cpu));
	CHECK(epoll_wait(ep, &ev, 1, 3000) == 1 && ev.events == EPOLLIN);
	len = sizeof(peer);
	child = accept4(fd, (void *)&peer, &len, SOCK_NONBLOCK);
	CHECK(child == slot && len == sizeof(peer) && !epoll_wait(ep, &ev, 1, 0));
	CHECK(!close(ep) && !close(fd));
	CHECK(!server_child(child, SOCK_NONBLOCK, addr, &peer, 4));
	return barrier("served", cpu);
}

static int server_probe(const char *name)
{
	unsigned long allowed = 0;
	CHECK(syscall(SYS_sched_getaffinity, 0, sizeof(allowed), &allowed) > 0);
	for (unsigned cpu = 0; cpu < 2 && (allowed & (1UL << cpu)); ++cpu) {
		unsigned long mask = 1UL << cpu;
		CHECK(!syscall(SYS_sched_setaffinity, 0, sizeof(mask), &mask));
		struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		/* tcp_socket restores Guest mode before bind, listen and accept. */
		int fd = tcp_socket(0);
		CHECK(!server_bind(fd, &addr));
		if (!strcmp(name, "listen-denied")) {
			CHECK(listen(fd, 4) == -1 && errno == EOPNOTSUPP);
			CHECK(option(fd, SO_ACCEPTCONN) == 0 && !barrier("unlisted", ntohs(addr.sin_port)));
			CHECK(!close(fd));
			return 0;
		}
		CHECK(!listen(fd, 4) && option(fd, SO_ACCEPTCONN) == 1);
		if (!strcmp(name, "accept-denied")) {
			CHECK(!barrier("unaccepted", ntohs(addr.sin_port)));
			struct pollfd p = {.fd = fd, .events = POLLIN};
			CHECK(poll(&p, 1, 3000) == 1 && p.revents == POLLIN);
			CHECK(accept(fd, NULL, NULL) == -1 && errno == EOPNOTSUPP);
			CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
			CHECK(!barrier("retained", 1) && !close(fd));
			return 0;
		}
		int conflict = tcp_socket(0);
		CHECK(conflict >= 0 && bind(conflict, (void *)&addr, sizeof(addr)) == -1);
		CHECK(errno == EADDRINUSE || errno == EACCES);
		CHECK(!close(conflict));
		for (int i = 0; i < 3; i++) {
			CHECK(!close(fd));
			fd = tcp_socket(0);
			CHECK(!server_bind(fd, &addr));
			CHECK(!listen(fd, 4) && option(fd, SO_ACCEPTCONN) == 1);
		}
		CHECK(!accept_wait(fd, &addr, cpu));
		CHECK(!server_queue(fd, &addr, cpu));
	}
	return 0;
}
