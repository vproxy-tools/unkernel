/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* TCP cases for the Native AArch64 kwsock probe. */
#pragma once

static int tcp_socket(int flags)
{
	if (enter_hostnet())
		return -1;
	int fd = socket(AF_INET, SOCK_STREAM | flags, 0);
	return enter_guestnet() ? -1 : fd;
}

static int connect_waits(struct sockaddr_in *server)
{
	for (int i = 1; i <= 3; ++i) {
		int fd = tcp_socket(0);
		CHECK(fd >= 0 && !barrier("hold", i));
		if (i == 1) {
			CHECK(!interrupt_recv(0));
			CHECK(connect(fd, (void *)server, sizeof(*server)) == -1 && errno == EINTR && alarms == 1);
			CHECK(!fcntl(fd, F_SETFL, O_NONBLOCK));
			CHECK(connect(fd, (void *)server, sizeof(*server)) == -1 && errno == EALREADY);
			CHECK(!fcntl(fd, F_SETFL, 0));
		} else if (i == 2) {
			announce_restart = 1;
			CHECK(!interrupt_recv(1));
		} else {
			CHECK(!timeout_ms(fd, SO_SNDTIMEO, 100));
			long long start = now_ms();
			CHECK(connect(fd, (void *)server, sizeof(*server)) == -1 && errno == EINPROGRESS);
			CHECK(now_ms() - start >= 90);
			CHECK(connect(fd, (void *)server, sizeof(*server)) == -1 && errno == EALREADY);
			CHECK(!timeout_ms(fd, SO_SNDTIMEO, 0));
		}
		if (i != 2)
			CHECK(!barrier("release", i));
		CHECK(!connect(fd, (void *)server, sizeof(*server)));
		CHECK(i != 2 || alarms == 1);
		announce_restart = 0;
		CHECK(connect(fd, (void *)server, sizeof(*server)) == -1 && errno == EISCONN);
		CHECK(option(fd, SO_ERROR) == 0 && !close(fd));
	}
	return 0;
}

static int refused(struct sockaddr_in *dst)
{
	char ch = 0;
	for (int i = 0; i < 4; ++i) {
		int fd = tcp_socket(i ? SOCK_NONBLOCK : 0);
		CHECK(fd >= 0);
		if (i == 3)
			CHECK(!barrier("hold", 4));
		CHECK(connect(fd, (void *)dst, sizeof(*dst)) == -1);
		if (!i) {
			CHECK(errno == ECONNREFUSED);
		} else {
			CHECK(errno == EINPROGRESS);
			if (i == 3) {
				/* Consume SO_ERROR before the peer publishes the failure. */
				CHECK(!barrier("failed", 4));
				CHECK(option(fd, SO_ERROR) == ECONNREFUSED);
				CHECK(!barrier("release", 4));
			} else {
				struct pollfd p = {.fd = fd, .events = POLLOUT};
				CHECK(poll(&p, 1, 10000) == 1 && (p.revents & POLLERR));
				int rc = i == 1 ? recv(fd, &ch, 1, 0) : send(fd, &ch, 1, MSG_NOSIGNAL);
				CHECK(rc == -1 && errno == ECONNREFUSED);
			}
		}
		CHECK(option(fd, SO_ERROR) == 0);
		struct pollfd after = {.fd = fd, .events = POLLOUT};
		CHECK(poll(&after, 1, 0) >= 0 && !(after.revents & POLLERR));
		CHECK(!close(fd));
	}
	return 0;
}

static int tcp_mixed(int fd)
{
	int udp, port, pair[2], p[2], ep = epoll_create1(0);
	CHECK(ep >= 0 && !bound_udp(&udp, &port));
	CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair) && !pipe(p));
	int fds[] = {fd, udp, pair[0], p[0], timer_once()};
	for (int i = 0; i < 5; ++i)
		CHECK(!epoll_interest(ep, EPOLL_CTL_ADD, fds[i], EPOLLIN | EPOLLONESHOT));
	CHECK(write(pair[1], "a", 1) == 1 && write(p[1], "b", 1) == 1);
	CHECK(!barrier("mix", port));
	int seen = 0;
	for (int i = 0; i < 5; ++i) {
		struct epoll_event ev;
		CHECK(epoll_wait(ep, &ev, 1, 3000) == 1 && ev.events == EPOLLIN);
		int j = 0;
		while (j < 5 && fds[j] != ev.data.fd)
			++j;
		CHECK(j < 5 && !(seen & (1 << j)));
		seen |= 1 << j;
	}
	char data[4097];
	CHECK(recv(udp, data, sizeof(data), 0) == sizeof(data));
	CHECK(recv(fd, data, 5, MSG_PEEK) == 5 && !memcmp(data, "first", 5));
	CHECK(recv(fd, data, 5, MSG_WAITALL) == 5 && !memcmp(data, "first", 5));
	CHECK(!close(ep) && !close(pair[1]) && !close(p[1]));
	for (int i = 1; i < 5; ++i)
		CHECK(!close(fds[i]));
	return 0;
}

static int sibling(int fd, unsigned cpu, int writing)
{
	CHECK(!progress(-1, cpu));
	if (!writing)
		CHECK(send(fd, "ping", 4, MSG_NOSIGNAL) == 4);
	printf("kwsock %s %u\n", writing ? "writer" : "duplex", cpu);
	fflush(stdout);
	return 0;
}

static volatile sig_atomic_t broken_pipe;

static void pipe_handler(int sig)
{
	(void)sig;
	++broken_pipe;
}

static int tcp_duplex(struct sockaddr_in *server, unsigned cpu)
{
	int fd = tcp_socket(0), status;
	CHECK(fd >= 0 && !barrier("joining", cpu));
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(progress(-1, cpu));
	CHECK(!connect(fd, (void *)server, sizeof(*server)));
	CHECK(waitpid(child, &status, 0) == child && !status);
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	CHECK(!getpeername(fd, (void *)&addr, &len) && len == sizeof(addr));
	CHECK(addr.sin_port == server->sin_port && addr.sin_addr.s_addr == server->sin_addr.s_addr);
	CHECK(!getsockname(fd, (void *)&addr, &len) && addr.sin_port);
	CHECK(!barrier("accepted", ntohs(addr.sin_port)));
	CHECK(!tcp_mixed(fd));

	/* A sibling sends while the parent waits for a large stream read. The peer's FIN ends WAITALL with a short, complete tail. */
	CHECK(!timeout_ms(fd, SO_RCVTIMEO, 5000));
	child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(sibling(fd, cpu, 0));
	static unsigned char data[40960];
	CHECK(recv(fd, data, sizeof(data), MSG_WAITALL) == 32775);
	for (int i = 0; i < 32775; ++i)
		CHECK(data[i] == (unsigned char)i);
	CHECK(waitpid(child, &status, 0) == child && !status);
	CHECK(recv(fd, data, 1, 0) == 0);
	struct pollfd p = {.fd = fd, .events = POLLRDHUP | POLLOUT};
	CHECK(poll(&p, 1, 3000) == 1 && (p.revents & POLLRDHUP) && (p.revents & POLLOUT));

	/* The peer has shut down writes and stopped reading. Wait for a
	 * stable full send queue before attempting a blocking reverse write. */
	memset(data, 'w', sizeof(data));
	int total = 0, attempts = 0;
	char reply[8];
	p.events = POLLOUT;
	CHECK(!timeout_ms(fd, SO_SNDTIMEO, 10000));
pressure:
	CHECK(++attempts <= 8);
	for (;;) {
		int n = send(fd, data, sizeof(data), MSG_DONTWAIT | MSG_NOSIGNAL);
		if (n > 0) {
			total += n;
			CHECK(total < 32 * 1024 * 1024);
			continue;
		}
		CHECK(n == -1 && errno == EAGAIN);
		int rc = poll(&p, 1, 100);
		if (rc) {
			CHECK(rc == 1 && p.revents == POLLOUT);
			continue;
		}
		/* A late ACK can leave room for a small write below the
		 * POLLOUT threshold. Probe the actual blocking write size. */
		n = send(fd, data, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
		if (n == -1 && errno == EAGAIN)
			break;
		CHECK(n == 1);
		++total;
	}
	CHECK(total && !barrier("pressure", total));
	child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(sibling(fd, cpu, 1));
	CHECK(send(fd, "w", 1, MSG_NOSIGNAL) == 1);
	CHECK(waitpid(child, &status, 0) == child && !status);
	/* An ACK can free a byte between the probe and the blocking send.
	 * In that case the peer hasn't read anything. Count the byte as
	 * padding and fill the queue again until the send really blocks.
	 */
	printf("kwsock sent %u\n", cpu);
	fflush(stdout);
	CHECK(fgets(reply, sizeof(reply), stdin));
	if (!strcmp(reply, "retry\n")) {
		++total;
		goto pressure;
	}
	CHECK(!strcmp(reply, "ok\n"));
	CHECK(poll(&p, 1, 3000) == 1 && (p.revents & POLLOUT));
	CHECK(send(fd, "!", 1, MSG_NOSIGNAL) == 1);
	CHECK(!shutdown(fd, SHUT_WR));
	struct sigaction sa = {.sa_handler = pipe_handler};
	CHECK(!sigaction(SIGPIPE, &sa, NULL));
	broken_pipe = 0;
	CHECK(send(fd, "x", 1, MSG_NOSIGNAL) == -1 && errno == EPIPE && !broken_pipe);
	CHECK(send(fd, "x", 1, 0) == -1 && errno == EPIPE && broken_pipe == 1);
	CHECK(poll(&p, 1, 0) == 1 && (p.revents & POLLHUP));
	CHECK(!barrier("finish", cpu) && !close(fd));
	return 0;
}

static int tcp_probe(const char *name)
{
	unsigned port, unused;
	char line[32];
	puts("kwsock tcp-ports");
	fflush(stdout);
	CHECK(fgets(line, sizeof(line), stdin) && sscanf(line, "%u %u", &port, &unused) == 2);
	CHECK(port && port <= 65535 && unused && unused <= 65535 && port != unused);
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
				   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	if (!strcmp(name, "connect")) {
		CHECK(!connect_waits(&addr));
		addr.sin_port = htons(unused);
		return refused(&addr);
	}
	unsigned long allowed = 0;
	CHECK(syscall(SYS_sched_getaffinity, 0, sizeof(allowed), &allowed) > 0);
	for (unsigned cpu = 0; cpu < 2 && (allowed & (1UL << cpu)); ++cpu) {
		unsigned long mask = 1UL << cpu;
		CHECK(!syscall(SYS_sched_setaffinity, 0, sizeof(mask), &mask));
		CHECK(!tcp_duplex(&addr, cpu));
	}
	return 0;
}
