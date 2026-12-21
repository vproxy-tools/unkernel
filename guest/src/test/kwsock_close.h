/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

/* Leave the last file reference to the child before it enters close(2). */
static int closing_child(int fd, pid_t *child)
{
	int p[2];
	CHECK(!pipe(p));
	*child = fork();
	CHECK(*child >= 0);
	if (!*child) {
		char ch;
		_exit(close(p[1]) || read(p[0], &ch, 1) != 1 || close(fd));
	}
	CHECK(!close(p[0]) && !close(fd));
	CHECK(write(p[1], "!", 1) == 1 && !close(p[1]));
	return 0;
}

static int rebind_udp(int port)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
				   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	if (enter_hostnet())
		return -1;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (enter_guestnet() || fd < 0 || bind(fd, (void *)&addr, sizeof(addr)))
		return -1;
	return fd;
}

/* The receiving Unix socket holds its own descriptor and the UDP file.
 * unix_gc frees the unreachable cycle from a worker, so the final fput
 * must use delayed_fput_work rather than task_work or close(2). */
static int delayed_close(int fd, unsigned cpu)
{
	int pair[2];
	CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
	int fds[] = {pair[1], fd};
	union {
		struct cmsghdr align;
		char bytes[CMSG_SPACE(sizeof(fds))];
	} control = {0};
	struct iovec iov = {.iov_base = "!", .iov_len = 1};
	struct msghdr msg = {
		.msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
	};
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	c->cmsg_len = CMSG_LEN(sizeof(fds));
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	memcpy(CMSG_DATA(c), fds, sizeof(fds));
	CHECK(sendmsg(pair[0], &msg, 0) == 1 && !close(fd));
	CHECK(!barrier("pinned", cpu));
	CHECK(!close(pair[1]) && !close(pair[0]));
	CHECK(!barrier("garbage", cpu));
	return 0;
}

static int close_cpu(unsigned cpu)
{
	int fd, port, status;
	pid_t child;
	CHECK(!bound_udp(&fd, &port));
	CHECK(!closing_child(fd, &child) && !barrier("closing", cpu));
	CHECK(!progress(-1, cpu) && !waitpid(child, &status, WNOHANG));
	CHECK(!kill(child, SIGKILL) && waitpid(child, &status, 0) == child);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);

	/* The old token is closed on the host, but its CLOSE_DONE has not
	 * reached Linux. A stale, high-sequence READY must be ignored. */
	fd = rebind_udp(port);
	CHECK(fd >= 0 && !barrier("reused", cpu));
	struct pollfd pollfd = {.fd = fd, .events = POLLIN};
	CHECK(!poll(&pollfd, 1, 20));

	/* Deliver the old completion twice while the new close waits. */
	CHECK(!closing_child(fd, &child) && !barrier("late", cpu));
	CHECK(!progress(-1, cpu) && !waitpid(child, &status, WNOHANG));
	CHECK(!barrier("resume-close", cpu));
	CHECK(waitpid(child, &status, 0) == child && !status);

	fd = rebind_udp(port);
	CHECK(fd >= 0 && !delayed_close(fd, cpu));
	fd = rebind_udp(port);
	CHECK(fd >= 0 && !close(fd));
	return 0;
}

static int close_probe(int early)
{
	if (early) {
		CHECK(!enter_hostnet());
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		CHECK(fd >= 0 && !close(fd));
		struct pollfd p = {.fd = socket(AF_INET, SOCK_DGRAM, 0), .events = POLLIN};
		CHECK(p.fd == fd && !poll(&p, 1, 0) && !close(p.fd));
		return 0;
	}
	unsigned long allowed = 0;
	CHECK(syscall(SYS_sched_getaffinity, 0, sizeof(allowed), &allowed) > 0);
	for (unsigned cpu = 0; cpu < 2 && (allowed & (1UL << cpu)); ++cpu) {
		unsigned long mask = 1UL << cpu;
		CHECK(!syscall(SYS_sched_setaffinity, 0, sizeof(mask), &mask));
		CHECK(!close_cpu(cpu));
	}
	return 0;
}
